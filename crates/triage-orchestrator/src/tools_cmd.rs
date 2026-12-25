//! `TriageSuite tools`: installs Hayabusa and Takajo, updates them, and says
//! which ones a run would use.
//!
//! Exit codes are `config check`'s: 0 when all is well (warnings included), 2
//! when something the user gave is wrong, 3 when something is missing or failed.

use crate::config_check::{self, CheckReport, Finding, Severity};
use crate::external::{find_bin, registry, BinSource, ResolvedConfig};
use crate::tools_config::{check_writable, write_bins, Error, Result};
use clap::builder::{PossibleValuesParser, TypedValueParser};
use clap::Subcommand;
use std::path::{Path, PathBuf};
use std::time::SystemTime;
use triage_core::error::RunExit;
use triage_tools::{
    asset_suffix, rules, sha256_of, tools_dir, Folder, Github, InstallOptions, InstallReport,
    InstalledTool, OutcomeStatus, Platform, Progress, RulesOutcome, RulesStatus, Tool, ToolOutcome,
    ToolsError,
};

pub(crate) const TOOLS: [Tool; 2] = [Tool::Hayabusa, Tool::Takajo];

const PIN_NOTE: &str = "this pins these versions: after a later `tools install`, run \
     `tools use --config` again, or remove `bin` to always use the installed version";

#[derive(Subcommand)]
pub enum ToolsAction {
    /// Show which Hayabusa and Takajo a run would use, and the latest
    /// versions if GitHub can be reached. Exit 3 when there is no Hayabusa.
    Status {
        /// Print one JSON object
        #[arg(long)]
        json: bool,
    },
    /// Install the latest releases from GitHub, or from zips with --from.
    /// Exit 2 when a zip or the TOML cannot be used, 3 when an install failed.
    Install {
        /// The tools to install (default: both)
        #[arg(value_name = "TOOL", value_parser = tool_parser())]
        tools: Vec<Tool>,
        /// A release zip, or a hayabusa-rules archive, to install without a
        /// network; repeat it for more
        #[arg(long, value_name = "ZIP")]
        from: Vec<PathBuf>,
        /// The SHA-256 that a --from zip must have; one for each, in order
        #[arg(long, value_name = "HEX", requires = "from")]
        sha256: Vec<String>,
        /// Also write the binaries' paths into this TOML config
        #[arg(long, value_name = "TOML")]
        config: Option<PathBuf>,
        /// Install again even if the latest version is there, or if the record
        /// of what is installed is damaged
        #[arg(long)]
        force: bool,
        /// Print one JSON object
        #[arg(long)]
        json: bool,
    },
    /// Update the detection rules of the installed Hayabusa
    UpdateRules {
        /// An archive of the hayabusa-rules repository, to use instead of the
        /// network
        #[arg(long, value_name = "ZIP")]
        from: Option<PathBuf>,
        /// Print one JSON object
        #[arg(long)]
        json: bool,
    },
    /// Write the paths of the installed tools into a TOML config, which is
    /// created if it does not exist
    Use {
        #[arg(long, value_name = "TOML")]
        config: PathBuf,
    },
}

fn tool_parser() -> impl TypedValueParser<Value = Tool> {
    PossibleValuesParser::new(TOOLS.map(Tool::key)).map(|key| {
        TOOLS
            .into_iter()
            .find(|tool| tool.key() == key)
            .expect("only the tools' keys are accepted")
    })
}

pub fn run(action: ToolsAction) -> RunExit {
    let result = match action {
        ToolsAction::Status { json } => Ok(status(json)),
        ToolsAction::Install {
            tools,
            from,
            sha256,
            config,
            force,
            json,
        } => {
            let opts = InstallOptions {
                tools,
                from,
                sha256,
                force,
                platform: Platform::current(),
            };
            install(&opts, config.as_deref(), json)
        }
        ToolsAction::UpdateRules { from, json } => update_rules(from.as_deref(), json),
        ToolsAction::Use { config } => use_installed(&config),
    };
    result.unwrap_or_else(|e| {
        eprintln!("Error: {e}");
        e.exit()
    })
}

impl From<ToolsError> for Error {
    fn from(e: ToolsError) -> Self {
        Error::Failed(e.to_string())
    }
}

fn open_folder() -> std::result::Result<Folder, ToolsError> {
    Folder::open(tools_dir()?)
}

fn print_json(value: &impl serde::Serialize) {
    println!(
        "{}",
        serde_json::to_string(value).expect("the report serializes")
    );
}

#[derive(serde::Serialize)]
struct Status {
    /// `None` when the environment does not say where it is.
    folder: Option<PathBuf>,
    tools: Vec<ToolStatus>,
    /// What could not be found out, and why.
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

#[derive(serde::Serialize)]
struct ToolStatus {
    tool: Tool,
    /// The managed install's, if its binary is there.
    installed_version: Option<String>,
    /// What a run without a config would start.
    bin: Option<PathBuf>,
    bin_source: Option<BinSource>,
    /// Of the rules beside `bin`.
    rules_newest_utc: Option<String>,
    /// Left out when GitHub did not say.
    #[serde(skip_serializing_if = "Option::is_none")]
    latest_version: Option<String>,
}

fn status(json: bool) -> RunExit {
    let mut notes = Vec::new();
    let mut folder_dir = None;
    let installed = open_folder().and_then(|folder| {
        folder_dir = Some(folder.dir().to_path_buf());
        folder.installed()
    });
    let mut installed = installed.unwrap_or_else(|e| {
        notes.push(format!("the installed versions are unknown: {e}"));
        Default::default()
    });

    let defaults = ResolvedConfig::default();
    let latest = latest_versions(&Github::from_env());
    let mut unknown: Vec<&str> = Vec::new();
    let mut why = None;
    let mut tools = Vec::new();
    for (tool, latest) in TOOLS.into_iter().zip(latest) {
        let found = registry::get(tool.key()).and_then(|entry| find_bin(entry, &defaults));
        let current = installed.tools.remove(tool.key()).filter(|current| {
            let there = is_there(folder_dir.as_deref(), current);
            if !there {
                notes.push(format!(
                    "{} {} was installed, but its binary is gone; `tools install` brings it back",
                    tool.key(),
                    current.version
                ));
            }
            there
        });
        let rules = found
            .as_ref()
            .filter(|_| tool == Tool::Hayabusa)
            .and_then(|bin| rules::newest_utc(&bin.path.with_file_name("rules")));
        let latest = latest.map_err(|e| {
            unknown.push(tool.key());
            // The other tool's is the same but for the address.
            why.get_or_insert(e.to_string());
        });
        tools.push(ToolStatus {
            tool,
            installed_version: current.map(|current| current.version),
            bin_source: found.as_ref().map(|bin| bin.source),
            bin: found.map(|bin| bin.path),
            rules_newest_utc: rules,
            latest_version: latest.ok(),
        });
    }
    if let Some(why) = why {
        notes.push(format!(
            "the latest version of {} is unknown: {why}",
            unknown.join(" and ")
        ));
    }
    let status = Status {
        folder: folder_dir,
        tools,
        note: (!notes.is_empty()).then(|| notes.join("\n")),
    };
    if json {
        print_json(&status);
    } else {
        print_status(&status);
    }
    // As in `config check`: without Hayabusa a run lacks its detections, while
    // without Takajo it only skips a report.
    let no_hayabusa = status
        .tools
        .iter()
        .any(|t| t.tool == Tool::Hayabusa && t.bin.is_none());
    if no_hayabusa {
        RunExit::InputMissing
    } else {
        RunExit::Success
    }
}

fn is_there(folder: Option<&Path>, tool: &InstalledTool) -> bool {
    folder.is_some_and(|folder| folder.join(&tool.bin).is_file())
}

/// The latest version of each of [`TOOLS`]. Asked for at the same time, so
/// that a network that never answers is waited for once.
fn latest_versions(gh: &Github) -> [std::result::Result<String, ToolsError>; 2] {
    std::thread::scope(|scope| {
        TOOLS
            .map(|tool| scope.spawn(move || gh.latest(tool.repo()).map(|r| r.version)))
            .map(|asking| asking.join().expect("asking GitHub does not panic"))
    })
}

fn print_status(status: &Status) {
    if let Some(folder) = &status.folder {
        println!("tools folder: {}", folder.display());
    }
    for tool in &status.tools {
        let key = tool.tool.key();
        match (&tool.bin, tool.bin_source) {
            (Some(bin), Some(source)) => {
                let from = match source {
                    BinSource::Config => "from the config",
                    BinSource::Managed => "managed install",
                    BinSource::Path => "found on PATH",
                };
                let version = match (source, &tool.installed_version) {
                    (BinSource::Managed, Some(version)) => format!(" {version}"),
                    _ => String::new(),
                };
                println!("{key}{version} ({from}): {}", bin.display());
            }
            _ => println!("{key}: not found"),
        }
        if let Some(newest) = &tool.rules_newest_utc {
            println!("  newest rule: {newest}");
        }
        if let Some(latest) = &tool.latest_version {
            let advice = advice(tool, latest, Platform::current());
            println!("  latest release: {latest}{advice}");
        }
    }
    if let Some(note) = &status.note {
        for line in note.lines() {
            println!("note: {line}");
        }
    }
}

/// What to add to the `latest` version of a tool.
fn advice(tool: &ToolStatus, latest: &str, platform: Platform) -> &'static str {
    if tool.installed_version.as_deref() == Some(latest) {
        ""
    } else if asset_suffix(tool.tool, platform).is_none() {
        " (not for this platform)"
    } else {
        " (`TriageSuite tools install` installs it)"
    }
}

/// What `tools install --json` prints.
#[derive(serde::Serialize)]
struct Installation {
    #[serde(flatten)]
    report: InstallReport,
    /// `None` without `--config`.
    config: Option<ConfigOutcome>,
    /// What `config check` says about the tools that are now installed, and
    /// every error in the config.
    findings: Vec<Finding>,
}

#[derive(serde::Serialize)]
struct ConfigOutcome {
    path: PathBuf,
    /// The tools whose `bin` is in it now.
    tools: Vec<Tool>,
    /// What writing the paths means for later installs, or why none were
    /// written.
    message: String,
}

fn install(opts: &InstallOptions, config: Option<&Path>, json: bool) -> Result<RunExit> {
    if let Some(toml) = config {
        // Before anything is downloaded.
        let tools = if opts.tools.is_empty() {
            &TOOLS[..]
        } else {
            &opts.tools
        };
        check_config(toml, tools)?;
    }
    let folder = open_folder()?;
    let github = opts.from.is_empty().then(Github::from_env);
    let report = triage_tools::install(&folder, github.as_ref(), opts, &mut print_progress());
    let from_zips = !opts.from.is_empty();

    // With only a rules archive, the tools are those that were there.
    let bins = if report.tools.is_empty() && report.refused.is_empty() {
        installed_bins(&folder).unwrap_or_default()
    } else {
        report
            .tools
            .iter()
            .filter_map(|tool| Some((tool.tool, tool.bin.clone()?)))
            .collect()
    };
    let mut exit = install_exit(&report, from_zips);
    let config_outcome = config.map(|toml| {
        let written = if bins.is_empty() {
            let why = if report.refused.is_empty() {
                "nothing was installed"
            } else {
                "a zip was refused"
            };
            Err(Error::Failed(why.to_string()))
        } else {
            write_bins(toml, &bins)
        };
        let (tools, message) = match written {
            Ok(()) => (tools_of(&bins), PIN_NOTE.to_string()),
            Err(e) => {
                exit = worse(exit, e.exit());
                (Vec::new(), format!("not changed: {e}"))
            }
        };
        ConfigOutcome {
            path: toml.to_path_buf(),
            tools,
            message,
        }
    });
    let checked = (!bins.is_empty()).then(|| check_tools(&tools_of(&bins), config));
    if let Some(checked) = &checked {
        exit = worse(exit, checked.exit());
    }
    let installation = Installation {
        report,
        config: config_outcome,
        findings: checked
            .as_ref()
            .map_or_else(Vec::new, |c| c.findings.clone()),
    };
    if json {
        print_json(&installation);
    } else {
        print_installation(&installation, from_zips);
        checked.iter().for_each(print_findings);
    }
    Ok(exit)
}

fn tools_of(bins: &[(Tool, PathBuf)]) -> Vec<Tool> {
    bins.iter().map(|(tool, _)| *tool).collect()
}

/// The exit code for both: 2 wins over 3, as in `config check`.
fn worse(a: RunExit, b: RunExit) -> RunExit {
    [RunExit::Usage, RunExit::InputMissing]
        .into_iter()
        .find(|exit| [a, b].contains(exit))
        .unwrap_or(RunExit::Success)
}

/// Whether the paths of `tools` can be written into `toml`, and a run would
/// then accept it. What it names may still be missing: it can be part of what
/// is about to be installed.
fn check_config(toml: &Path, tools: &[Tool]) -> Result<()> {
    check_writable(toml, tools)?;
    if !toml.exists() {
        return Ok(());
    }
    let mut checked = check_tools(tools, Some(toml));
    checked.findings.retain(Finding::is_invalid);
    if checked.findings.is_empty() {
        return Ok(());
    }
    Err(Error::Invalid(format!(
        "{} was not changed: a run would not accept it\n{}",
        toml.display(),
        checked.to_lines()
    )))
}

fn install_exit(report: &InstallReport, from_zips: bool) -> RunExit {
    let failed = report.tools.iter().any(|tool| match tool.status {
        OutcomeStatus::Failed => true,
        // A run does without Takajo.
        OutcomeStatus::Unavailable => tool.tool == Tool::Hayabusa,
        OutcomeStatus::Installed | OutcomeStatus::Updated | OutcomeStatus::Current => false,
    });
    // After an install from GitHub, the rules that came with it still work.
    // Rules from a zip are what the user asked for.
    let no_rules = from_zips
        && report
            .rules
            .as_ref()
            .is_some_and(|rules| rules.status != RulesStatus::Updated);
    if !report.refused.is_empty() {
        RunExit::Usage
    } else if failed || no_rules {
        RunExit::InputMissing
    } else {
        RunExit::Success
    }
}

/// `config check`, keeping the findings about `tools`, and every error in a
/// `config`: a run stops on it, or lacks something, whichever table it is in.
/// Without a config, what is wrong with another tool is not this command's.
fn check_tools(tools: &[Tool], config: Option<&Path>) -> CheckReport {
    let mut report = config_check::check(config, None, &[], &[], SystemTime::now());
    report.findings.retain(|finding| {
        let is_error = finding.severity == Severity::Error;
        match &finding.tool {
            Some(key) => {
                (config.is_some() && is_error) || tools.iter().any(|tool| tool.key() == key)
            }
            None => true,
        }
    });
    report
}

fn print_findings(checked: &CheckReport) {
    if !checked.findings.is_empty() {
        println!("{}", checked.to_lines());
    }
}

/// Tells on stderr, a line at a time, what an install is doing. A download gets
/// a line for each tenth of it.
fn print_progress() -> impl FnMut(Progress) {
    let mut last = None;
    move |progress| match progress {
        Progress::Checking { tool } => {
            eprintln!("{}: looking up the latest release", tool.key());
        }
        Progress::Downloading { tool, done, total } => {
            let tenth = (done.saturating_mul(10) / total.max(1)).min(10);
            if last.replace((tool, tenth)) != Some((tool, tenth)) {
                eprintln!(
                    "{}: downloading {}% of {:.1} MB",
                    tool.key(),
                    tenth * 10,
                    total as f64 / 1e6
                );
            }
        }
        Progress::Unpacking { tool } => eprintln!("{}: unpacking and trying it", tool.key()),
        Progress::UpdatingRules => eprintln!("hayabusa: updating the rules"),
    }
}

fn print_installation(installation: &Installation, from_zips: bool) {
    // As in `install_exit`.
    let rules_problem = if from_zips { "Error" } else { "Warning" };
    let report = &installation.report;
    let mut licences = Vec::new();
    for tool in &report.tools {
        print_outcome(tool);
        if matches!(
            tool.status,
            OutcomeStatus::Installed | OutcomeStatus::Updated
        ) {
            licences.push(licence(tool.tool));
        }
    }
    for zip in &report.refused {
        eprintln!("Error: {}", zip.message);
        if let Some(sha256) = &zip.sha256 {
            eprintln!("  SHA-256 of {}: {sha256}", zip.file);
        }
    }
    if let Some(rules) = &report.rules {
        print_rules(rules, rules_problem);
    }
    if !licences.is_empty() {
        println!(
            "These are Yamato Security's releases (https://github.com/Yamato-Security), under \
             their own licences: {}",
            licences.join("; ")
        );
    }
    if let Some(config) = &installation.config {
        print_config(config);
    }
}

/// As the tool's own repository states it.
fn licence(tool: Tool) -> &'static str {
    match tool {
        Tool::Hayabusa => "Hayabusa RPL-1.5, its rules the Detection Rule License",
        Tool::Takajo => "Takajo AGPL-3.0",
    }
}

fn print_outcome(tool: &ToolOutcome) {
    let key = tool.tool.key();
    let version = tool.version.as_deref().unwrap_or_default();
    let message = tool.message.as_deref().unwrap_or_default();
    match tool.status {
        OutcomeStatus::Installed => println!("{key} {version} installed"),
        OutcomeStatus::Updated => println!(
            "{key} updated from {} to {version}",
            tool.previous.as_deref().unwrap_or_default()
        ),
        OutcomeStatus::Current => println!("{key} {version} is the latest already"),
        OutcomeStatus::Unavailable if tool.tool == Tool::Takajo => {
            eprintln!("Warning: {message}; a run skips it");
        }
        OutcomeStatus::Unavailable | OutcomeStatus::Failed => eprintln!("Error: {key}: {message}"),
    }
    if let Some(bin) = &tool.bin {
        println!("  {}", bin.display());
    }
    if let Some(sha256) = &tool.sha256 {
        println!("  SHA-256 of the zip: {sha256}");
    }
}

/// `problem` is what it is called when they were not updated.
fn print_rules(rules: &RulesOutcome, problem: &str) {
    match rules.status {
        RulesStatus::Updated => println!("Hayabusa's rules were updated"),
        RulesStatus::Failed | RulesStatus::Skipped => eprintln!(
            "{problem}: the rules were not updated: {}",
            rules.message.as_deref().unwrap_or_default()
        ),
    }
    if let Some(newest) = &rules.newest_utc {
        println!("  newest rule: {newest}");
    }
    if let Some(sha256) = &rules.sha256 {
        println!("  SHA-256 of the archive: {sha256}");
    }
}

fn print_config(config: &ConfigOutcome) {
    if config.tools.is_empty() {
        eprintln!("Error: {}: {}", config.path.display(), config.message);
        return;
    }
    let keys: Vec<&str> = config.tools.iter().map(|tool| tool.key()).collect();
    println!(
        "wrote the path of {} into {}; {}",
        keys.join(" and "),
        config.path.display(),
        config.message
    );
}

fn update_rules(from: Option<&Path>, json: bool) -> Result<RunExit> {
    let folder = open_folder()?;
    eprintln!("hayabusa: updating the rules");
    let (mut outcome, invalid) = match from {
        None => (rules::update_online(&folder, &Github::from_env()), false),
        Some(zip) => match rules::import_archive(&folder, zip) {
            Ok(outcome) => (outcome, false),
            Err(e) => (rules::failed(&folder, &e), is_about_zip(&e, zip)),
        },
    };
    if let Some(zip) = from.filter(|_| outcome.sha256.is_none()) {
        // To compare with the original also when it was refused.
        outcome.sha256 = sha256_of(zip).ok();
    }
    if json {
        print_json(&outcome);
    } else {
        print_rules(&outcome, "Error");
    }
    Ok(match outcome.status {
        RulesStatus::Updated => RunExit::Success,
        _ if invalid => RunExit::Usage,
        _ => RunExit::InputMissing,
    })
}

/// Whether the user gave a zip that cannot be used. An install refuses those
/// with the same exit code.
fn is_about_zip(e: &ToolsError, zip: &Path) -> bool {
    match e {
        ToolsError::NotRecognised(_)
        | ToolsError::WrongPlatform { .. }
        | ToolsError::NoAsset { .. }
        | ToolsError::UnsafeEntry(_) => true,
        ToolsError::Io { path, .. } => path == zip,
        _ => false,
    }
}

/// The binaries of the installed tools that are there.
fn installed_bins(folder: &Folder) -> Result<Vec<(Tool, PathBuf)>> {
    let mut installed = folder.installed()?;
    Ok(TOOLS
        .into_iter()
        .filter_map(|tool| Some((tool, installed.tools.remove(tool.key())?)))
        .filter(|(_, current)| is_there(Some(folder.dir()), current))
        .map(|(tool, current)| (tool, folder.dir().join(current.bin)))
        .collect())
}

fn use_installed(toml: &Path) -> Result<RunExit> {
    let folder = open_folder()?;
    let bins = installed_bins(&folder)?;
    if bins.is_empty() {
        return Err(Error::Failed(format!(
            "nothing is installed in {}; run `TriageSuite tools install` first",
            folder.dir().display()
        )));
    }
    let tools = tools_of(&bins);
    check_config(toml, &tools)?;
    write_bins(toml, &bins)?;
    print_config(&ConfigOutcome {
        path: toml.to_path_buf(),
        tools: tools.clone(),
        message: PIN_NOTE.to_string(),
    });
    for tool in TOOLS {
        if !tools.contains(&tool) {
            eprintln!("Warning: {} is not installed", tool.key());
        }
    }
    let checked = check_tools(&tools, Some(toml));
    print_findings(&checked);
    Ok(checked.exit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use triage_tools::{Arch, Os};

    fn outcome(tool: Tool, status: OutcomeStatus) -> ToolOutcome {
        ToolOutcome {
            tool,
            status,
            version: None,
            previous: None,
            bin: None,
            sha256: None,
            message: None,
        }
    }

    #[test]
    fn only_what_a_run_needs_or_the_user_gave_fails_an_install() {
        let exit = |tool, status| {
            let report = InstallReport {
                tools: vec![outcome(tool, status)],
                ..Default::default()
            };
            install_exit(&report, false).code()
        };
        assert_eq!(exit(Tool::Takajo, OutcomeStatus::Unavailable), 0);
        assert_eq!(exit(Tool::Hayabusa, OutcomeStatus::Unavailable), 3);
        assert_eq!(exit(Tool::Takajo, OutcomeStatus::Failed), 3);
        assert_eq!(exit(Tool::Hayabusa, OutcomeStatus::Current), 0);

        let report = InstallReport {
            rules: Some(RulesOutcome {
                status: RulesStatus::Failed,
                newest_utc: None,
                sha256: None,
                message: None,
            }),
            ..Default::default()
        };
        assert_eq!(install_exit(&report, false).code(), 0);
        assert_eq!(install_exit(&report, true).code(), 3);
    }

    #[test]
    fn a_wrong_input_wins_over_something_missing() {
        use RunExit::{InputMissing, Success, Usage};
        for (a, b, both) in [
            (Success, Success, Success),
            (Success, InputMissing, InputMissing),
            (InputMissing, Usage, Usage),
            (Usage, InputMissing, Usage),
            (Usage, Success, Usage),
        ] {
            assert_eq!(worse(a, b), both);
        }
    }

    const LINUX_ARM: Platform = Platform {
        os: Os::Linux,
        arch: Arch::Aarch64,
    };

    #[test]
    fn an_install_is_only_advised_where_it_can_work() {
        let status = |tool, installed: Option<&str>| ToolStatus {
            tool,
            installed_version: installed.map(String::from),
            bin: None,
            bin_source: None,
            rules_newest_utc: None,
            latest_version: None,
        };
        let advice = |tool, installed| advice(&status(tool, installed), "2.0", LINUX_ARM);
        assert!(advice(Tool::Hayabusa, Some("1.0")).contains("tools install"));
        assert_eq!(advice(Tool::Hayabusa, Some("2.0")), "");
        assert_eq!(advice(Tool::Takajo, None), " (not for this platform)");
    }

    #[test]
    fn a_zip_that_install_refuses_is_wrong_input_for_the_rules_too() {
        let zip = Path::new("takajo.zip");
        let no_asset = ToolsError::NoAsset {
            tool: Tool::Takajo,
            platform: LINUX_ARM,
        };
        assert!(is_about_zip(&no_asset, zip));
        assert!(!is_about_zip(&ToolsError::Busy, zip));
    }
}
