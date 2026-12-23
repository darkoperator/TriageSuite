//! `TriageSuite config check`: the problems a `--config` TOML would cause a
//! run, reported before the run instead of during it.

use crate::external::config::{HayabusaConfig, IisDetectionsConfig, TakajoConfig};
use crate::external::tool::ExternalTool;
use crate::external::{
    registry, resolve_bin, resolve_hayabusa_relative, ExternalConfig, ResolvedConfig,
};
use crate::iis_detections;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};
use triage_core::error::RunExit;
use triage_core::timestamp;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Error,
    Warning,
    Info,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub code: &'static str,
    pub tool: Option<String>,
    pub key: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ToolCheck {
    pub tool: String,
    pub enabled: bool,
    pub bin: Option<PathBuf>,
    pub version: Option<String>,
    pub rules: Option<PathBuf>,
    pub rules_newest_utc: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CheckReport {
    pub config: PathBuf,
    pub profile: Option<String>,
    pub profiles: Vec<String>,
    pub findings: Vec<Finding>,
    pub tools: Vec<ToolCheck>,
}

/// Error codes that mean the TOML (or a value in it) is wrong: a run would
/// exit 2, or Hayabusa would refuse or panic on the value.
const INVALID_CLASS: [&str; 10] = [
    "invalid_config",
    "unknown_profile",
    "threads_zero",
    "profile_drops_details",
    "unknown_level",
    "takajo_needs_json",
    "unknown_tool_key",
    "detection_rule_invalid",
    "detections_only_disabled",
    "no_detection_rules",
];

/// Error codes that mean something the TOML names is not there.
const MISSING_CLASS: [&str; 5] = [
    "config_missing",
    "bin_not_found",
    "rules_missing",
    "rules_config_missing",
    "detection_rules_missing",
];

/// How long a tool gets to answer `--version`.
const VERSION_TIMEOUT: Duration = Duration::from_secs(10);

/// Rules last updated more than this many whole days ago are a warning.
const RULES_STALE_DAYS: i64 = 30;

/// Every level Hayabusa's `is_valid_level` accepts, compared after
/// lowercasing (src/detections/configs.rs): each `LEVEL` variant's
/// `to_full()` and `to_abbrev()` (src/level.rs).
const HAYABUSA_LEVELS: [&str; 12] = [
    "undefined",
    "undef",
    "informational",
    "info",
    "low",
    "medium",
    "med",
    "high",
    "critical",
    "crit",
    "emergency",
    "emer",
];

/// The levels Takajo's `checkArgs` accepts, compared exactly
/// (src/takajopkg/general.nim).
const TAKAJO_LEVELS: [&str; 5] = ["critical", "high", "medium", "low", "informational"];

/// Hayabusa output profiles that replace the `Details` column with
/// `AllFieldInfo` (`all-field-info`, `all-field-info-verbose`).
const ALL_FIELD_INFO_PREFIX: &str = "all-field-info";

impl CheckReport {
    /// 2 when any error is in the invalid class, otherwise 3 when any is in
    /// the missing class, otherwise 0. Warnings and info never count.
    pub fn exit(&self) -> RunExit {
        let errors = || {
            self.findings
                .iter()
                .filter(|f| f.severity == Severity::Error)
        };
        if errors().any(|f| INVALID_CLASS.contains(&f.code)) {
            RunExit::Usage
        } else if errors().any(|f| MISSING_CLASS.contains(&f.code)) {
            RunExit::InputMissing
        } else {
            RunExit::Success
        }
    }

    /// One line per finding: `<severity>  <tool>.<key>  <message>`. A
    /// finding without a key shows only its tool; one about the file as a
    /// whole shows `config`.
    pub fn to_lines(&self) -> String {
        self.findings
            .iter()
            .map(|f| {
                let severity = match f.severity {
                    Severity::Error => "error",
                    Severity::Warning => "warning",
                    Severity::Info => "info",
                };
                let place = match (&f.tool, &f.key) {
                    (Some(tool), Some(key)) => format!("{tool}.{key}"),
                    (Some(tool), None) => tool.clone(),
                    (None, Some(key)) => key.clone(),
                    (None, None) => "config".to_string(),
                };
                format!("{severity}  {place}  {}", f.message)
            })
            .collect::<Vec<_>>()
            .join("\n")
    }
}

fn finding(
    severity: Severity,
    code: &'static str,
    tool: Option<&str>,
    key: Option<&str>,
    message: impl Into<String>,
) -> Finding {
    Finding {
        severity,
        code,
        tool: tool.map(str::to_string),
        key: key.map(str::to_string),
        message: message.into(),
    }
}

/// Check `toml` the way `run --config <toml> [--profile] [--only] [--skip]`
/// would read it, plus the traps a parse alone does not catch. `now` dates
/// the rules' age.
///
/// What `run` itself rejects — an unreadable or unparsable file, an unknown
/// profile, a tool's `validate` failing, an unknown `--only`/`--skip` key —
/// is reported with `run`'s own message and is never dropped by `--skip`,
/// since `run` would still exit on it. Everything else is per tool and only
/// for a tool that is enabled once `--skip` is applied.
pub fn check(
    toml: &Path,
    profile: Option<&str>,
    only: &[String],
    skip: &[String],
    now: SystemTime,
) -> CheckReport {
    let mut report = CheckReport {
        config: toml.to_path_buf(),
        profile: profile.map(str::to_string),
        profiles: Vec::new(),
        findings: Vec::new(),
        tools: Vec::new(),
    };
    let iis_selected = match crate::registry::select_for_run(only, skip, &Default::default()) {
        Ok(tools) => tools.iter().any(|t| t.key == iis_detections::TOOL_KEY),
        Err(e) => {
            report
                .findings
                .push(finding(Severity::Error, "unknown_tool_key", None, None, e));
            false
        }
    };
    let text = match std::fs::read_to_string(toml) {
        Ok(text) => text,
        Err(e) => {
            // `run`'s wording for the same failure (`load_external_config`).
            report.findings.push(finding(
                Severity::Error,
                "config_missing",
                None,
                None,
                format!("cannot read config {}: {e}", toml.display()),
            ));
            return report;
        }
    };
    let parsed = match ExternalConfig::parse(&text) {
        Ok(parsed) => parsed,
        Err(e) => {
            report
                .findings
                .push(finding(Severity::Error, "invalid_config", None, None, e.0));
            return report;
        }
    };
    report.profiles = parsed.profiles.keys().cloned().collect();
    report.profiles.sort();
    let mut resolved = match parsed.apply_profile(profile) {
        Ok(resolved) => resolved,
        Err(e) => {
            // `resolve`'s own message: it fails the same way first.
            report
                .findings
                .push(finding(Severity::Error, "unknown_profile", None, None, e.0));
            return report;
        }
    };
    // `resolve`'s validation, tool by tool, so the finding can name the tool.
    // `run` validates before applying `--skip`, so this does too.
    for tool in registry::ALL {
        if let Err(e) = tool.validate(&resolved) {
            let code = match tool.key() {
                "takajo" => "takajo_needs_json",
                _ => "invalid_config",
            };
            report
                .findings
                .push(finding(Severity::Error, code, Some(tool.key()), None, e.0));
        }
    }
    for tool in registry::ALL {
        if skip.iter().any(|k| k == tool.key()) {
            tool.disable(&mut resolved);
        }
    }
    // Slots published by tools that will run, in registry order: a tool whose
    // `requires()` slot no earlier running tool publishes is skipped by the
    // driver (Takajo without Hayabusa), so it is not checked either.
    let mut published: Vec<&'static str> = Vec::new();
    for tool in registry::ALL {
        let enabled = tool.enabled(&resolved)
            && tool
                .requires()
                .is_none_or(|req| published.contains(&req.slot));
        if enabled {
            published.extend(tool.publishable_slots());
        }
        let mut checked = ToolCheck {
            tool: tool.key().to_string(),
            enabled,
            bin: None,
            version: None,
            rules: None,
            rules_newest_utc: None,
        };
        if enabled {
            check_bin(*tool, &resolved, &mut checked, &mut report.findings);
            match tool.key() {
                "hayabusa" => {
                    check_hayabusa(&resolved.hayabusa, &mut checked, now, &mut report.findings)
                }
                "takajo" => check_takajo(&resolved.takajo, &mut report.findings),
                _ => {}
            }
        }
        report.tools.push(checked);
    }
    let config_dir = toml.parent().unwrap_or(Path::new(""));
    report.tools.push(check_iis_detections(
        &resolved.iis_detections,
        iis_selected,
        config_dir,
        &mut report.findings,
    ));
    report
}

/// How many skipped rules a finding names. A whole Sigma checkout has thousands.
const SKIPPED_NAMED: usize = 3;

fn skipped_message(skipped: &[String]) -> String {
    let count = skipped.len();
    let rules = if count == 1 { "rule" } else { "rules" };
    let named = skipped[..count.min(SKIPPED_NAMED)].join("; ");
    let more = match count.saturating_sub(SKIPPED_NAMED) {
        0 => String::new(),
        more => format!("; and {more} more"),
    };
    format!("{count} {rules} skipped: {named}{more}")
}

/// The rules IISTriage would detect with load. It is built in, so there is no
/// binary or version to report, and `enabled` is about its detections.
fn check_iis_detections(
    cfg: &IisDetectionsConfig,
    selected: bool,
    config_dir: &Path,
    findings: &mut Vec<Finding>,
) -> ToolCheck {
    const TOOL: &str = iis_detections::TOOL_KEY;
    if selected {
        let (problems, skipped) = match iis_detections::load(cfg, config_dir) {
            Ok(rules) => (Vec::new(), rules.map(|r| r.skipped).unwrap_or_default()),
            Err(refusal) => (refusal.problems, refusal.skipped),
        };
        findings.extend(
            problems
                .into_iter()
                .map(|p| finding(Severity::Error, p.code, Some(TOOL), Some(p.key), p.message)),
        );
        if !skipped.is_empty() {
            findings.push(finding(
                Severity::Warning,
                "detection_rules_skipped",
                Some(TOOL),
                Some("detections.rules"),
                skipped_message(&skipped),
            ));
        }
    }
    ToolCheck {
        tool: TOOL.to_string(),
        enabled: selected && cfg.enabled,
        bin: None,
        version: None,
        rules: None,
        rules_newest_utc: None,
    }
}

/// The binary resolves, as a run resolves it, and answers `--version`.
fn check_bin(
    tool: &dyn ExternalTool,
    resolved: &ResolvedConfig,
    checked: &mut ToolCheck,
    findings: &mut Vec<Finding>,
) {
    let key = tool.key();
    let configured = tool.bin(resolved);
    let Some(bin) = resolve_bin(configured) else {
        // Hayabusa missing leaves a run with no Sigma detections and Takajo
        // with nothing to read; Takajo missing costs only its own report.
        let (severity, consequence) = match key {
            "hayabusa" => (Severity::Error, "a run would produce no Hayabusa timeline"),
            _ => (Severity::Warning, "a run would skip it"),
        };
        findings.push(finding(
            severity,
            "bin_not_found",
            Some(key),
            Some("bin"),
            format!("{key} binary not found: {configured} ({consequence})"),
        ));
        return;
    };
    checked.version = read_version(&bin, VERSION_TIMEOUT);
    if checked.version.is_none() {
        findings.push(finding(
            Severity::Warning,
            "version_unreadable",
            Some(key),
            Some("bin"),
            format!("could not read a version from {} --version", bin.display()),
        ));
    }
    checked.bin = Some(bin);
}

/// A set optional string, treating `""` as unset the way the argv builders
/// do (`push_opt`).
fn set(value: &Option<String>) -> Option<&str> {
    value.as_deref().filter(|v| !v.is_empty())
}

fn check_hayabusa(
    cfg: &HayabusaConfig,
    checked: &mut ToolCheck,
    now: SystemTime,
    findings: &mut Vec<Finding>,
) {
    const TOOL: Option<&str> = Some("hayabusa");
    if cfg.threads == Some(0) {
        findings.push(finding(
            Severity::Error,
            "threads_zero",
            TOOL,
            Some("threads"),
            "threads = 0 is passed through as --threads 0, which Hayabusa 4 panics on \
             (\"Worker threads cannot be set to 0\"); omit it to use one worker per core",
        ));
    }
    if let Some(profile) = set(&cfg.profile).filter(|p| p.starts_with(ALL_FIELD_INFO_PREFIX)) {
        findings.push(finding(
            Severity::Error,
            "profile_drops_details",
            TOOL,
            Some("profile"),
            format!(
                "profile {profile} replaces the timeline's Details column with AllFieldInfo, \
                 so the Takajo stack queries have nothing to read (no duckdb/stacks.sql)"
            ),
        ));
    }
    if let Some(level) = set(&cfg.min_level) {
        if !HAYABUSA_LEVELS.contains(&level.to_lowercase().as_str()) {
            findings.push(finding(
                Severity::Error,
                "unknown_level",
                TOOL,
                Some("min_level"),
                format!(
                    "unknown min_level {level:?}; Hayabusa accepts (any case) {}",
                    HAYABUSA_LEVELS.join(", ")
                ),
            ));
        }
    }
    for (key, value) in [
        ("timeline_start", &cfg.timeline_start),
        ("timeline_end", &cfg.timeline_end),
    ] {
        if set(value).is_some() {
            findings.push(finding(
                Severity::Info,
                "timeline_bounds",
                TOOL,
                Some(key),
                format!("{key} is set in the TOML; a run's --start/--end overrides it"),
            ));
        }
    }

    // Rules paths resolve against Hayabusa's own directory, as a run resolves
    // them. Without the binary a relative path has nothing to resolve
    // against; `bin_not_found` already says why.
    let dir = checked.bin.as_deref().and_then(Path::parent);
    let resolve = |value: &Option<String>| {
        let raw = set(value)?;
        if dir.is_none() && !Path::new(raw).is_absolute() {
            return None;
        }
        resolve_hayabusa_relative(&Some(raw.to_string()), dir).map(PathBuf::from)
    };
    for (key, code, value) in [
        ("rules", "rules_missing", &cfg.rules),
        ("rules_config", "rules_config_missing", &cfg.rules_config),
    ] {
        if let Some(path) = resolve(value).filter(|p| !p.exists()) {
            findings.push(finding(
                Severity::Error,
                code,
                TOOL,
                Some(key),
                format!("{key} not found: {}", path.display()),
            ));
        }
    }

    // The rules' age: the configured directory, or Hayabusa's default
    // `rules/` beside its binary when `rules` is unset.
    let rules = match set(&cfg.rules) {
        Some(_) => resolve(&cfg.rules),
        None => dir.map(|d| d.join("rules")),
    };
    let Some(rules) = rules.filter(|p| p.is_dir()) else {
        return;
    };
    let newest = newest_mtime(&rules);
    checked.rules = Some(rules);
    let Some(newest) = newest else {
        return;
    };
    checked.rules_newest_utc =
        timestamp::system_time_to_datetime(newest).map(timestamp::dt_to_iso8601);
    // A rules file dated after `now` (clock skew) is fresh, not negative days old.
    if let Some(days) = timestamp::whole_days_between(newest, now).map(|d| d.max(0)) {
        let severity = if days > RULES_STALE_DAYS {
            Severity::Warning
        } else {
            Severity::Info
        };
        findings.push(finding(
            severity,
            "rules_age",
            TOOL,
            Some("rules"),
            format!("rules last updated {days} days ago"),
        ));
    }
}

fn check_takajo(cfg: &TakajoConfig, findings: &mut Vec<Finding>) {
    if let Some(level) = set(&cfg.level) {
        if !TAKAJO_LEVELS.contains(&level) {
            findings.push(finding(
                Severity::Error,
                "unknown_level",
                Some("takajo"),
                Some("level"),
                format!(
                    "unknown level {level:?}; Takajo accepts critical, high, medium, low or \
                     informational (lowercase)"
                ),
            ));
        }
    }
}

/// The newest modification time of any file under `dir`, recursively.
/// Symlinks are not followed, so a link cycle cannot loop.
fn newest_mtime(dir: &Path) -> Option<SystemTime> {
    let mut newest: Option<SystemTime> = None;
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.path().symlink_metadata() else {
                continue;
            };
            if meta.is_dir() {
                pending.push(entry.path());
            } else if meta.is_file() {
                if let Ok(modified) = meta.modified() {
                    newest = Some(newest.map_or(modified, |n| n.max(modified)));
                }
            }
        }
    }
    newest
}

/// The first non-empty line `bin --version` prints, if it exits successfully
/// within `timeout`. Run from the binary's own directory, as a run invokes
/// it, with stdin closed and an argument vector (never a shell).
fn read_version(bin: &Path, timeout: Duration) -> Option<String> {
    let mut cmd = Command::new(bin);
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    if let Some(parent) = bin.parent() {
        cmd.current_dir(parent);
    }
    let mut child = cmd.spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        // A read error leaves whatever arrived; the exit status decides.
        let _ = stdout.read_to_string(&mut text);
        let _ = tx.send(text);
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(20));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    };
    if !status.success() {
        return None;
    }
    // The child has exited; a grandchild still holding the pipe open must
    // not hold this up past the deadline.
    let remaining = deadline.saturating_duration_since(Instant::now());
    let text = rx
        .recv_timeout(remaining.max(Duration::from_millis(100)))
        .ok()?;
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external::ExternalConfig;
    use std::fs;
    use std::time::Duration;
    use tempfile::TempDir;

    const DAY: Duration = Duration::from_secs(86_400);

    /// A fixed instant well inside every platform's `SystemTime` range:
    /// 2026-01-01T00:00:00Z.
    fn t0() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_767_225_600)
    }

    fn write_toml(dir: &Path, text: &str) -> PathBuf {
        let path = dir.join("triage.toml");
        fs::write(&path, text).unwrap();
        path
    }

    /// An empty file standing in for a tool binary: enough for `resolve_bin`,
    /// and its version cannot be read.
    fn fake_bin(dir: &Path, name: &str) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, b"").unwrap();
        path
    }

    /// A TOML literal string (single quotes: no escapes, so a Windows path's
    /// backslashes survive).
    fn lit(path: &Path) -> String {
        format!("'{}'", path.display())
    }

    fn run(text: &str) -> (TempDir, CheckReport) {
        let td = TempDir::new().unwrap();
        let toml = write_toml(td.path(), text);
        let report = check(&toml, None, &[], &[], t0());
        (td, report)
    }

    fn finding<'a>(report: &'a CheckReport, code: &str) -> &'a Finding {
        report
            .findings
            .iter()
            .find(|f| f.code == code)
            .unwrap_or_else(|| panic!("no {code} finding in {:#?}", report.findings))
    }

    fn has(report: &CheckReport, code: &str) -> bool {
        report.findings.iter().any(|f| f.code == code)
    }

    fn tool<'a>(report: &'a CheckReport, key: &str) -> &'a ToolCheck {
        report
            .tools
            .iter()
            .find(|t| t.tool == key)
            .unwrap_or_else(|| panic!("no {key} tool in {:#?}", report.tools))
    }

    #[test]
    fn threads_zero_is_an_error() {
        let td = TempDir::new().unwrap();
        let toml = write_toml(
            td.path(),
            &format!(
                "[hayabusa]\nbin = {}\nthreads = 0\n[takajo]\nenabled = false\n",
                lit(&td.path().join("absent-hayabusa"))
            ),
        );
        let report = check(&toml, None, &[], &[], t0());
        let f = finding(&report, "threads_zero");
        assert_eq!(f.severity, Severity::Error);
        assert_eq!(f.tool.as_deref(), Some("hayabusa"));
        assert_eq!(f.key.as_deref(), Some("threads"));
        // The bin is missing too, but an invalid value outranks a missing one.
        assert!(has(&report, "bin_not_found"));
        assert_eq!(report.exit(), RunExit::Usage);
    }

    #[test]
    fn all_field_info_profile_is_an_error_naming_stacks() {
        for profile in ["all-field-info", "all-field-info-verbose"] {
            let td = TempDir::new().unwrap();
            let bin = fake_bin(&td.path().join("bin"), "hayabusa");
            let toml = write_toml(
                td.path(),
                &format!(
                    "[hayabusa]\nbin = {}\nprofile = \"{profile}\"\n[takajo]\nenabled = false\n",
                    lit(&bin)
                ),
            );
            let report = check(&toml, None, &[], &[], t0());
            let f = finding(&report, "profile_drops_details");
            assert_eq!(f.severity, Severity::Error);
            assert_eq!(f.key.as_deref(), Some("profile"));
            assert!(f.message.contains("no duckdb/stacks.sql"), "{}", f.message);
            assert_eq!(report.exit(), RunExit::Usage);
        }
        // Hayabusa's other output profiles keep Details.
        let td = TempDir::new().unwrap();
        let bin = fake_bin(&td.path().join("bin"), "hayabusa");
        let toml = write_toml(
            td.path(),
            &format!(
                "[hayabusa]\nbin = {}\nprofile = \"super-verbose\"\n[takajo]\nenabled = false\n",
                lit(&bin)
            ),
        );
        assert!(!has(
            &check(&toml, None, &[], &[], t0()),
            "profile_drops_details"
        ));
    }

    #[test]
    fn unknown_profile_is_an_error() {
        let text = "[profiles.quick.hayabusa]\nmin_level = \"high\"\n\
                    [profiles.full-hunt.hayabusa]\nenable_all_rules = true\n";
        let td = TempDir::new().unwrap();
        let toml = write_toml(td.path(), text);
        let report = check(&toml, Some("nope"), &[], &[], t0());
        let f = finding(&report, "unknown_profile");
        assert_eq!(f.severity, Severity::Error);
        // `resolve`'s text, except that it lists the profiles in `HashMap`
        // order, which differs between two parses of the same file.
        let expected = ExternalConfig::parse(text)
            .unwrap()
            .resolve(Some("nope"))
            .unwrap_err()
            .0;
        let sorted = |m: &str| {
            let mut chars: Vec<char> = m.chars().collect();
            chars.sort_unstable();
            chars
        };
        assert!(expected.starts_with("unknown profile: nope (available: "));
        assert_eq!(sorted(&f.message), sorted(&expected), "{}", f.message);
        assert_eq!(report.profile.as_deref(), Some("nope"));
        assert_eq!(report.profiles, ["full-hunt", "quick"]);
        assert_eq!(report.exit(), RunExit::Usage);
    }

    /// Hayabusa's `is_valid_level` (src/detections/configs.rs) lowercases its
    /// argument and compares it with every `LEVEL` variant's `to_full()` and
    /// `to_abbrev()` (src/level.rs): informational/info, low, medium/med,
    /// high, critical/crit, emergency/emer, undefined/undef. Takajo's
    /// `checkArgs` (src/takajopkg/general.nim) compares `level` exactly,
    /// case-sensitive, against critical, high, medium, low, informational.
    #[test]
    fn unknown_min_level_is_an_error() {
        let level_finding = |hayabusa_level: &str, takajo_level: &str| {
            let td = TempDir::new().unwrap();
            let bin_dir = td.path().join("bin");
            let hb = fake_bin(&bin_dir, "hayabusa");
            let tj = fake_bin(&bin_dir, "takajo");
            let toml = write_toml(
                td.path(),
                &format!(
                    "[hayabusa]\nbin = {}\nmin_level = \"{hayabusa_level}\"\n\
                     [takajo]\nbin = {}\nlevel = \"{takajo_level}\"\n",
                    lit(&hb),
                    lit(&tj)
                ),
            );
            check(&toml, None, &[], &[], t0())
                .findings
                .into_iter()
                .filter(|f| f.code == "unknown_level")
                .map(|f| (f.tool.unwrap(), f.key.unwrap(), f.severity))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            level_finding("severe", ""),
            [("hayabusa".into(), "min_level".into(), Severity::Error)]
        );
        assert_eq!(
            level_finding("informational", "High"),
            [("takajo".into(), "level".into(), Severity::Error)]
        );
        for accepted in [
            "informational",
            "info",
            "low",
            "medium",
            "med",
            "high",
            "critical",
            "crit",
            "emergency",
            "emer",
            "undefined",
            "undef",
            "HIGH",
            "Med",
            "",
        ] {
            assert_eq!(level_finding(accepted, ""), [], "hayabusa {accepted:?}");
        }
        for accepted in ["critical", "high", "medium", "low", "informational", ""] {
            assert_eq!(level_finding("", accepted), [], "takajo {accepted:?}");
        }
        for rejected in ["info", "med", "crit", "emergency", "LOW"] {
            assert_eq!(level_finding("", rejected).len(), 1, "takajo {rejected:?}");
        }
    }

    #[test]
    fn missing_hayabusa_bin_is_an_error_missing_takajo_a_warning() {
        let td = TempDir::new().unwrap();
        let toml = write_toml(
            td.path(),
            &format!(
                "[hayabusa]\nbin = {}\n[takajo]\nbin = {}\n",
                lit(&td.path().join("absent-hayabusa")),
                lit(&td.path().join("absent-takajo"))
            ),
        );
        let report = check(&toml, None, &[], &[], t0());
        let missing: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.code == "bin_not_found")
            .map(|f| (f.tool.as_deref().unwrap(), f.severity))
            .collect();
        assert_eq!(
            missing,
            [("hayabusa", Severity::Error), ("takajo", Severity::Warning)]
        );
        assert_eq!(tool(&report, "hayabusa").bin, None);
        assert_eq!(report.exit(), RunExit::InputMissing);

        // Takajo alone missing is only a warning: the run goes ahead without it.
        let bin = fake_bin(&td.path().join("bin"), "hayabusa");
        let toml = write_toml(
            td.path(),
            &format!(
                "[hayabusa]\nbin = {}\n[takajo]\nbin = {}\n",
                lit(&bin),
                lit(&td.path().join("absent-takajo"))
            ),
        );
        let report = check(&toml, None, &[], &[], t0());
        assert_eq!(
            tool(&report, "hayabusa").bin.as_deref(),
            Some(bin.as_path())
        );
        assert_eq!(report.exit(), RunExit::Success, "{:#?}", report.findings);
    }

    /// Sets `path`'s mtime.
    fn touch(path: &Path, at: SystemTime) {
        fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(at)
            .unwrap();
    }

    /// A Hayabusa install in `<td>/bin`: the fake binary and a `rules/`
    /// directory whose newest file is dated `newest`.
    fn hayabusa_install(td: &TempDir, newest: SystemTime) -> PathBuf {
        let bin_dir = td.path().join("bin");
        let bin = fake_bin(&bin_dir, "hayabusa");
        let nested = bin_dir.join("rules").join("hayabusa").join("builtin");
        fs::create_dir_all(&nested).unwrap();
        let old = bin_dir.join("rules").join("old.yml");
        fs::write(&old, "title: old").unwrap();
        touch(&old, newest - DAY * 400);
        let new = nested.join("new.yml");
        fs::write(&new, "title: new").unwrap();
        touch(&new, newest);
        bin
    }

    #[test]
    fn rules_resolved_against_hayabusa_dir() {
        let td = TempDir::new().unwrap();
        let bin = hayabusa_install(&td, t0());
        let toml = write_toml(
            td.path(),
            &format!(
                "[hayabusa]\nbin = {}\nrules = \"rules\"\n[takajo]\nenabled = false\n",
                lit(&bin)
            ),
        );
        let report = check(&toml, None, &[], &[], t0() + DAY);
        let hayabusa = tool(&report, "hayabusa");
        assert_eq!(
            hayabusa.rules.as_deref(),
            Some(td.path().join("bin").join("rules").as_path())
        );
        assert_eq!(
            hayabusa.rules_newest_utc.as_deref(),
            Some("2026-01-01T00:00:00.0000000Z")
        );
        assert!(!has(&report, "rules_missing"), "{:#?}", report.findings);
        assert_eq!(report.exit(), RunExit::Success);

        // Unset `rules` measures Hayabusa's default rules/ beside its binary.
        let toml = write_toml(
            td.path(),
            &format!(
                "[hayabusa]\nbin = {}\n[takajo]\nenabled = false\n",
                lit(&bin)
            ),
        );
        let report = check(&toml, None, &[], &[], t0() + DAY);
        assert_eq!(
            tool(&report, "hayabusa").rules.as_deref(),
            Some(td.path().join("bin").join("rules").as_path())
        );
    }

    #[test]
    fn missing_rules_paths_are_the_missing_class() {
        let td = TempDir::new().unwrap();
        let bin = fake_bin(&td.path().join("bin"), "hayabusa");
        let toml = write_toml(
            td.path(),
            &format!(
                "[hayabusa]\nbin = {}\nrules = \"./rules\"\nrules_config = \"./rules/config\"\n\
                 [takajo]\nenabled = false\n",
                lit(&bin)
            ),
        );
        let report = check(&toml, None, &[], &[], t0());
        let rules = finding(&report, "rules_missing");
        assert_eq!(rules.severity, Severity::Error);
        assert_eq!(rules.key.as_deref(), Some("rules"));
        let rules_config = finding(&report, "rules_config_missing");
        assert_eq!(rules_config.key.as_deref(), Some("rules_config"));
        assert!(
            rules_config.message.contains(
                &td.path()
                    .join("bin")
                    .join("rules")
                    .join("config")
                    .display()
                    .to_string()
            ),
            "{}",
            rules_config.message
        );
        assert_eq!(report.exit(), RunExit::InputMissing);
    }

    #[test]
    fn rules_older_than_30_days_warn() {
        let td = TempDir::new().unwrap();
        let bin = hayabusa_install(&td, t0());
        let toml = write_toml(
            td.path(),
            &format!(
                "[hayabusa]\nbin = {}\n[takajo]\nenabled = false\n",
                lit(&bin)
            ),
        );
        let age = |now: SystemTime| {
            let report = check(&toml, None, &[], &[], now);
            let f = finding(&report, "rules_age").clone();
            (f.severity, f.message, report.exit())
        };
        let (severity, message, exit) = age(t0() + DAY * 31);
        assert_eq!(severity, Severity::Warning);
        assert!(message.contains("31 days ago"), "{message}");
        assert_eq!(exit, RunExit::Success);
        let (severity, message, _) = age(t0() + DAY * 29);
        assert_eq!(severity, Severity::Info);
        assert!(message.contains("29 days ago"), "{message}");
        // A rules mtime after `now` (clock skew, a future-dated file) is
        // "0 days ago", not a negative age.
        let (severity, message, _) = age(t0() - DAY * 2);
        assert_eq!(severity, Severity::Info);
        assert!(
            message.contains("rules last updated 0 days ago"),
            "{message}"
        );
    }

    /// A run skips Takajo when Hayabusa does not run: Takajo `requires()`
    /// Hayabusa's JSONL, and the driver reports the missing prerequisite
    /// instead of invoking it. So nothing about Takajo can fail that run.
    /// (`--only` never stops Hayabusa: it selects in-process parsers.)
    #[test]
    fn takajo_is_not_checked_when_hayabusa_will_not_run() {
        let td = TempDir::new().unwrap();
        let takajo = format!(
            "[takajo]\nbin = {}\nlevel = \"High\"\n",
            lit(&td.path().join("absent-takajo"))
        );
        let cases = [
            (format!("[hayabusa]\nenabled = false\n{takajo}"), vec![]),
            (
                format!(
                    "[hayabusa]\nbin = {}\n{takajo}",
                    lit(&td.path().join("absent-hayabusa"))
                ),
                vec!["hayabusa".to_string()],
            ),
        ];
        for (text, skip) in cases {
            let toml = write_toml(td.path(), &text);
            let report = check(&toml, None, &[], &skip, t0());
            assert!(report.findings.is_empty(), "{text}\n{:#?}", report.findings);
            assert!(!tool(&report, "takajo").enabled);
            assert_eq!(report.exit(), RunExit::Success);
        }

        // `takajo_needs_json` still stands under `--skip hayabusa`: run
        // validates the resolved config before applying `--skip`.
        let toml = write_toml(
            td.path(),
            "[hayabusa]\njson = false\n[takajo]\nenabled = true\n",
        );
        let report = check(&toml, None, &[], &["hayabusa".to_string()], t0());
        assert!(has(&report, "takajo_needs_json"));
        assert_eq!(report.exit(), RunExit::Usage);
    }

    #[test]
    fn the_hayabusa_level_message_lists_every_accepted_level() {
        let td = TempDir::new().unwrap();
        let bin = fake_bin(&td.path().join("bin"), "hayabusa");
        let toml = write_toml(
            td.path(),
            &format!(
                "[hayabusa]\nbin = {}\nmin_level = \"severe\"\n[takajo]\nenabled = false\n",
                lit(&bin)
            ),
        );
        let report = check(&toml, None, &[], &[], t0());
        let message = &finding(&report, "unknown_level").message;
        for level in HAYABUSA_LEVELS {
            assert!(message.contains(level), "{level} missing from {message}");
        }
    }

    #[test]
    fn timeline_bounds_in_toml_are_info() {
        let td = TempDir::new().unwrap();
        let bin = fake_bin(&td.path().join("bin"), "hayabusa");
        let toml = write_toml(
            td.path(),
            &format!(
                "[hayabusa]\nbin = {}\ntimeline_start = \"2026-01-01 00:00:00 +00:00\"\n\
                 timeline_end = \"2026-02-01 00:00:00 +00:00\"\n[takajo]\nenabled = false\n",
                lit(&bin)
            ),
        );
        let report = check(&toml, None, &[], &[], t0());
        let bounds: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.code == "timeline_bounds")
            .map(|f| (f.severity, f.key.as_deref().unwrap()))
            .collect();
        assert_eq!(
            bounds,
            [
                (Severity::Info, "timeline_start"),
                (Severity::Info, "timeline_end")
            ]
        );
        assert!(finding(&report, "timeline_bounds")
            .message
            .contains("--start/--end"));
        assert_eq!(report.exit(), RunExit::Success);
    }

    #[test]
    fn skip_hayabusa_drops_its_findings() {
        let td = TempDir::new().unwrap();
        let toml = write_toml(
            td.path(),
            &format!(
                "[hayabusa]\nbin = {}\nthreads = 0\nmin_level = \"severe\"\n[takajo]\nenabled = false\n",
                lit(&td.path().join("absent-hayabusa"))
            ),
        );
        let report = check(&toml, None, &[], &["hayabusa".to_string()], t0());
        assert!(
            report
                .findings
                .iter()
                .all(|f| f.tool.as_deref() != Some("hayabusa")),
            "{:#?}",
            report.findings
        );
        assert!(!tool(&report, "hayabusa").enabled);
        assert_eq!(report.exit(), RunExit::Success);
    }

    #[test]
    fn unknown_keys_report_like_run() {
        let text = "[hayabusa]\nbin = \"h\"\nrulez = \"./r\"\n";
        let (_td, report) = run(text);
        let f = finding(&report, "invalid_config");
        assert_eq!(f.severity, Severity::Error);
        assert_eq!(f.message, ExternalConfig::parse(text).unwrap_err().0);
        assert_eq!(report.exit(), RunExit::Usage);
    }

    #[test]
    fn takajo_without_json_is_an_error() {
        let text = "[hayabusa]\njson = false\n[takajo]\nenabled = true\n";
        let (_td, report) = run(text);
        let f = finding(&report, "takajo_needs_json");
        assert_eq!(f.severity, Severity::Error);
        assert_eq!(f.tool.as_deref(), Some("takajo"));
        let expected = ExternalConfig::parse(text)
            .unwrap()
            .resolve(None)
            .unwrap_err()
            .0;
        assert_eq!(f.message, expected);
        assert_eq!(report.exit(), RunExit::Usage);
    }

    #[test]
    fn a_missing_config_file_is_the_missing_class() {
        let td = TempDir::new().unwrap();
        let report = check(&td.path().join("nope.toml"), None, &[], &[], t0());
        let f = finding(&report, "config_missing");
        assert!(
            f.message.starts_with("cannot read config "),
            "{}",
            f.message
        );
        assert_eq!(report.exit(), RunExit::InputMissing);
    }

    #[test]
    fn unknown_tool_keys_are_rejected_like_run() {
        let (td, _) = run("");
        let toml = td.path().join("triage.toml");
        for (only, skip) in [
            (vec!["nope".to_string()], vec![]),
            (vec![], vec!["nope".to_string()]),
        ] {
            let report = check(&toml, None, &only, &skip, t0());
            let f = finding(&report, "unknown_tool_key");
            assert_eq!(f.message, "unknown tool key: nope");
            assert_eq!(report.exit(), RunExit::Usage);
        }
        // `--only` names in-process parsers; an external key there is
        // unknown, exactly as `run --only hayabusa` exits 2.
        let report = check(&toml, None, &["hayabusa".to_string()], &[], t0());
        assert!(has(&report, "unknown_tool_key"));
    }

    #[test]
    fn an_unreadable_version_is_a_warning() {
        let td = TempDir::new().unwrap();
        let bin = fake_bin(&td.path().join("bin"), "hayabusa");
        let toml = write_toml(
            td.path(),
            &format!(
                "[hayabusa]\nbin = {}\n[takajo]\nenabled = false\n",
                lit(&bin)
            ),
        );
        let report = check(&toml, None, &[], &[], t0());
        assert_eq!(
            finding(&report, "version_unreadable").severity,
            Severity::Warning
        );
        assert_eq!(tool(&report, "hayabusa").version, None);
        assert_eq!(report.exit(), RunExit::Success);
    }

    /// A script that prints a version line for `--version` and fails for
    /// anything else.
    fn version_script(dir: &Path, version: &str) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        #[cfg(windows)]
        {
            let path = dir.join("hayabusa.cmd");
            fs::write(
                &path,
                format!("@echo off\r\nif \"%~1\"==\"--version\" (echo {version}& exit /b 0)\r\nexit /b 1\r\n"),
            )
            .unwrap();
            path
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = dir.join("hayabusa");
            fs::write(
                &path,
                format!(
                    "#!/bin/sh\n[ \"$1\" = \"--version\" ] || exit 1\necho\necho '{version}'\n"
                ),
            )
            .unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            path
        }
    }

    #[test]
    fn the_version_is_read_from_the_bin() {
        let td = TempDir::new().unwrap();
        let bin = version_script(&td.path().join("bin"), "Hayabusa v9.9.9");
        let toml = write_toml(
            td.path(),
            &format!(
                "[hayabusa]\nbin = {}\n[takajo]\nenabled = false\n",
                lit(&bin)
            ),
        );
        let report = check(&toml, None, &[], &[], t0());
        assert_eq!(
            tool(&report, "hayabusa").version.as_deref(),
            Some("Hayabusa v9.9.9")
        );
        assert!(
            !has(&report, "version_unreadable"),
            "{:#?}",
            report.findings
        );
    }

    #[test]
    fn profiles_are_listed_and_a_profile_overlay_is_checked() {
        let td = TempDir::new().unwrap();
        let bin = fake_bin(&td.path().join("bin"), "hayabusa");
        let toml = write_toml(
            td.path(),
            &format!(
                "[hayabusa]\nbin = {}\n[takajo]\nenabled = false\n\
                 [profiles.fast.hayabusa]\nthreads = 0\n",
                lit(&bin)
            ),
        );
        assert!(!has(&check(&toml, None, &[], &[], t0()), "threads_zero"));
        let report = check(&toml, Some("fast"), &[], &[], t0());
        assert!(has(&report, "threads_zero"));
        assert_eq!(report.profiles, ["fast"]);
    }

    #[test]
    fn config_check_reports_invalid_rule() {
        const OFF: &str = "[hayabusa]\nenabled = false\n[takajo]\nenabled = false\n";
        let td = TempDir::new().unwrap();
        fs::write(td.path().join("a.yml"), "title: Not a rule\n").unwrap();
        fs::write(td.path().join("b.yml"), "title: Nor this\n").unwrap();
        let toml = write_toml(
            td.path(),
            &format!("{OFF}[iis.detections]\nrules = [\"a.yml\", \"b.yml\", \"absent\"]\n"),
        );
        let report = check(&toml, None, &[], &[], t0());
        let found: Vec<_> = report
            .findings
            .iter()
            .map(|f| (f.severity, f.code, f.tool.as_deref(), f.key.as_deref()))
            .collect();
        let at = (Some("iis"), Some("detections.rules"));
        assert_eq!(
            found,
            [
                (Severity::Error, "detection_rules_missing", at.0, at.1),
                (Severity::Error, "detection_rule_invalid", at.0, at.1),
                (Severity::Error, "detection_rule_invalid", at.0, at.1),
            ]
        );
        assert!(report.findings[1].message.contains("Not a rule"));
        assert!(tool(&report, "iis").enabled);
        assert_eq!(report.exit(), RunExit::Usage);

        // A run without IISTriage never loads the rules.
        for (only, skip) in [(vec!["evtx".into()], vec![]), (vec![], vec!["iis".into()])] {
            let report = check(&toml, None, &only, &skip, t0());
            assert!(report.findings.is_empty(), "{:#?}", report.findings);
            assert!(!tool(&report, "iis").enabled);
        }

        for (settings, code, exit) in [
            (
                "rules = [\"absent\"]",
                "detection_rules_missing",
                RunExit::InputMissing,
            ),
            ("min_level = \"severe\"", "unknown_level", RunExit::Usage),
            ("builtin = false", "no_detection_rules", RunExit::Usage),
            (
                "enabled = false\ndetections_only = true",
                "detections_only_disabled",
                RunExit::Usage,
            ),
        ] {
            let toml = write_toml(td.path(), &format!("{OFF}[iis.detections]\n{settings}\n"));
            let report = check(&toml, None, &[], &[], t0());
            assert_eq!(finding(&report, code).severity, Severity::Error);
            assert_eq!(report.findings.len(), 1, "{:#?}", report.findings);
            assert_eq!(report.exit(), exit, "{settings}");
        }
    }

    #[test]
    fn skipped_detection_rules_are_a_warning() {
        const OFF: &str = "[hayabusa]\nenabled = false\n[takajo]\nenabled = false\n";
        let td = TempDir::new().unwrap();
        let rules = td.path().join("rules");
        fs::create_dir(&rules).unwrap();
        for n in 1..=5 {
            fs::write(
                rules.join(format!("r{n}.yml")),
                format!(
                    "title: Windows rule {n}\nid: r{n}\nlevel: low\n\
                     logsource:\n  product: windows\n\
                     detection:\n  sel:\n    Image: x\n  condition: sel\n"
                ),
            )
            .unwrap();
        }
        let run = |settings: &str| {
            let toml = write_toml(
                td.path(),
                &format!("{OFF}[iis.detections]\nrules = [\"rules\"]\n{settings}\n"),
            );
            check(&toml, None, &[], &[], t0())
        };

        let report = run("");
        assert_eq!(report.findings.len(), 1, "{:#?}", report.findings);
        let f = finding(&report, "detection_rules_skipped");
        assert_eq!(f.severity, Severity::Warning);
        assert_eq!(f.tool.as_deref(), Some("iis"));
        assert_eq!(f.key.as_deref(), Some("detections.rules"));
        assert!(f.message.starts_with("5 rules skipped"), "{}", f.message);
        assert!(f.message.contains("Windows rule 3"), "{}", f.message);
        assert!(!f.message.contains("Windows rule 4"), "{}", f.message);
        assert!(f.message.ends_with("and 2 more"), "{}", f.message);
        // A finding is one line of the report.
        assert!(!f.message.contains('\n'), "{}", f.message);
        assert_eq!(report.exit(), RunExit::Success);

        // It explains why there is nothing left to run.
        let report = run("builtin = false");
        assert!(has(&report, "no_detection_rules"));
        assert!(has(&report, "detection_rules_skipped"));
        assert_eq!(report.exit(), RunExit::Usage);
    }

    #[test]
    fn human_lines_are_severity_tool_key_message() {
        let report = CheckReport {
            config: PathBuf::from("triage.toml"),
            profile: None,
            profiles: Vec::new(),
            findings: vec![
                Finding {
                    severity: Severity::Error,
                    code: "threads_zero",
                    tool: Some("hayabusa".into()),
                    key: Some("threads".into()),
                    message: "m1".into(),
                },
                Finding {
                    severity: Severity::Warning,
                    code: "bin_not_found",
                    tool: Some("takajo".into()),
                    key: None,
                    message: "m2".into(),
                },
                Finding {
                    severity: Severity::Error,
                    code: "invalid_config",
                    tool: None,
                    key: None,
                    message: "m3".into(),
                },
            ],
            tools: Vec::new(),
        };
        assert_eq!(
            report.to_lines(),
            "error  hayabusa.threads  m1\nwarning  takajo  m2\nerror  config  m3"
        );
    }

    #[test]
    fn json_field_names_are_snake_case() {
        let (_td, report) = run("[hayabusa]\nenabled = false\n[takajo]\nenabled = false\n");
        let json = serde_json::to_value(&report).unwrap();
        for key in ["config", "profile", "profiles", "findings", "tools"] {
            assert!(json.get(key).is_some(), "{key} missing from {json}");
        }
        let tool = &json["tools"][0];
        for key in [
            "tool",
            "enabled",
            "bin",
            "version",
            "rules",
            "rules_newest_utc",
        ] {
            assert!(tool.get(key).is_some(), "{key} missing from {tool}");
        }
    }
}
