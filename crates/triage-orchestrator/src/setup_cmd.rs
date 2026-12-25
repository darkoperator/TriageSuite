//! `TriageSuite setup`: what the installers need done that they cannot do
//! themselves. Hidden, since nobody runs it by hand.
//!
//! `path add` and `path remove` edit the system `PATH` on Windows. Telling
//! running programs about the change is left to the installer: it takes a
//! window message. `post-install` installs Hayabusa and Takajo, and never fails
//! an install that has otherwise worked.

use crate::external::{find_bin, find_in, registry, BinSource, ResolvedConfig};
use crate::tools_cmd::TOOLS;
use clap::Subcommand;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use triage_core::error::RunExit;
use triage_tools::Tool;

#[cfg(any(windows, test))]
const NOT_THE_SESSION_USER: &str = "this installer is not running as the signed-in user.";

/// Follows "Install it", "Install them" or "Update them".
const LATER: &str = "later from OxideLens Settings, with TriageSuite tools install, \
     or offline with TriageSuite tools install --from <zip>.";

/// How often a running `tools install` is checked for having ended.
const POLL: Duration = Duration::from_millis(100);

/// What `TriageSuite` can be called on `PATH`, in the order Windows tries.
#[cfg(windows)]
const EXTENSIONS: &[&str] = &[".com", ".exe", ".bat", ".cmd"];
#[cfg(not(windows))]
const EXTENSIONS: &[&str] = &[""];

#[derive(Subcommand)]
pub enum SetupAction {
    /// Edit the system PATH (Windows only)
    Path {
        #[command(subcommand)]
        action: PathAction,
    },
    /// Install Hayabusa and Takajo as the last step of an installer. Exit 0
    /// even when that did not work: the output says why, and what to do.
    PostInstall {
        /// The folder TriageSuite was installed into
        #[arg(long, value_name = "DIR")]
        install_dir: PathBuf,
        /// Stop the installation of the tools after this long
        #[arg(long, value_name = "N", default_value_t = 600)]
        timeout_secs: u64,
    },
}

#[derive(Subcommand)]
pub enum PathAction {
    /// Add a folder at the end, unless it is there
    Add { dir: String },
    /// Remove a folder, however often it is there
    Remove { dir: String },
}

pub fn run(action: SetupAction) -> RunExit {
    match action {
        SetupAction::Path { action } => edit_path(&action),
        SetupAction::PostInstall {
            install_dir,
            timeout_secs,
        } => {
            post_install(&install_dir, Duration::from_secs(timeout_secs));
            RunExit::Success
        }
    }
}

#[cfg(not(windows))]
fn edit_path(_action: &PathAction) -> RunExit {
    eprintln!("Windows only");
    RunExit::Usage
}

#[cfg(windows)]
fn edit_path(action: &PathAction) -> RunExit {
    let (PathAction::Add { dir } | PathAction::Remove { dir }) = action;
    if !can_be_on_path(dir) {
        eprintln!("Error: {dir} is not the full path of a folder that can be on PATH");
        return RunExit::Usage;
    }
    let (result, done, nothing_to_do) = match action {
        PathAction::Add { dir } => (
            windows::change_system_path(|path| path_with_entry(path, dir)),
            "added",
            "already present",
        ),
        PathAction::Remove { dir } => (
            windows::change_system_path(|path| path_without_entry(path, dir)),
            "removed",
            "not present",
        ),
    };
    match result {
        Ok(changed) => {
            say(if changed { done } else { nothing_to_do });
            RunExit::Success
        }
        Err(e) => {
            eprintln!("Error: the system PATH: {e}");
            RunExit::InputMissing
        }
    }
}

/// A relative folder on the system `PATH` would let any working directory
/// supply programs, and a `;` would make two entries of one.
#[cfg(windows)]
fn can_be_on_path(dir: &str) -> bool {
    Path::new(dir).is_absolute() && !dir.contains(';')
}

/// `println!` panics when nobody reads the output any more, and an installer
/// may stop listening.
fn say(text: &str) {
    let _ = writeln!(std::io::stdout(), "{text}");
}

/// Whether two `PATH` entries name the same folder as they are written:
/// whatever their case, and with or without a trailing `\`. Variables are not
/// expanded.
pub fn same_entry(a: &str, b: &str) -> bool {
    let key = |entry: &str| entry.strip_suffix('\\').unwrap_or(entry).to_lowercase();
    key(a) == key(b)
}

/// The Windows `PATH` `current` with `entry` at its end, or `None` if it is
/// there already. The rest stays as it is, byte for byte.
pub fn path_with_entry(current: &str, entry: &str) -> Option<String> {
    if current.split(';').any(|there| same_entry(there, entry)) {
        return None;
    }
    let separator = if current.is_empty() || current.ends_with(';') {
        ""
    } else {
        ";"
    };
    Some(format!("{current}{separator}{entry}"))
}

/// The Windows `PATH` `current` without any copy of `entry`, or `None` if it
/// has none. The other entries stay as they are, empty ones included.
pub fn path_without_entry(current: &str, entry: &str) -> Option<String> {
    let entries: Vec<&str> = current.split(';').collect();
    let kept: Vec<&str> = entries
        .iter()
        .copied()
        .filter(|there| !same_entry(there, entry))
        .collect();
    (kept.len() < entries.len()).then(|| kept.join(";"))
}

/// The first file called `name` plus one of `exts` in the folders of `path`.
/// The extensions are tried in order in each folder. Entries that are not
/// absolute are passed over: they depend on the current directory.
pub fn first_on_path(path: &str, name: &str, exts: &[&str]) -> Option<PathBuf> {
    let names: Vec<String> = exts.iter().map(|ext| format!("{name}{ext}")).collect();
    find_in(
        std::env::split_paths(path).filter(|dir| dir.is_absolute()),
        &names,
    )
}

/// How the Hayabusa and Takajo step ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepOutcome {
    Installed,
    /// `code` is `None` when it did not start, or did not end by itself.
    Failed {
        code: Option<i32>,
    },
    TimedOut,
    Skipped {
        why: String,
    },
}

/// Run `<suite> tools install`, which prints where this process does, and kill
/// it, with all it started, if it takes longer than `timeout`.
pub fn run_tools_install(suite: &Path, timeout: Duration) -> StepOutcome {
    run_tools_install_with(suite, timeout, &mut std::io::stderr())
}

/// [`run_tools_install`], saying on `diagnostics` why it did not start. That
/// nobody reads them any more is not an error.
fn run_tools_install_with(
    suite: &Path,
    timeout: Duration,
    diagnostics: &mut dyn Write,
) -> StepOutcome {
    let started = Instant::now();
    let mut command = Command::new(suite);
    command.args(["tools", "install"]).stdin(Stdio::null());
    // A process group of its own, for `kill_tree`.
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            let _ = writeln!(diagnostics, "{}: {e}", suite.display());
            return StepOutcome::Failed { code: None };
        }
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return StepOutcome::Installed,
            Ok(Some(status)) => {
                return StepOutcome::Failed {
                    code: status.code(),
                }
            }
            Ok(None) if started.elapsed() >= timeout => {
                stop(&mut child);
                return StepOutcome::TimedOut;
            }
            Ok(None) => std::thread::sleep(POLL),
            Err(_) => {
                stop(&mut child);
                return StepOutcome::Failed { code: None };
            }
        }
    }
}

/// Kill `child` and what it started: a Hayabusa that updates its rules would
/// go on changing them. `kill` is for when that did not work, and fails when
/// the process has already ended; `wait` reaps it either way.
fn stop(child: &mut Child) {
    let _ = kill_tree(child.id())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    let _ = child.kill();
    let _ = child.wait();
}

/// By its full path: an installer runs this as administrator, and what is on
/// `PATH` is not up to it.
#[cfg(windows)]
fn kill_tree(pid: u32) -> Command {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    let mut command = Command::new(Path::new(&root).join(r"System32\taskkill.exe"));
    command.args(["/T", "/F", "/PID", &pid.to_string()]);
    command
}

/// `pid` leads a process group. A negative number is the whole group.
#[cfg(unix)]
fn kill_tree(pid: u32) -> Command {
    let mut command = Command::new("/bin/kill");
    command.args(["-KILL", "--", &format!("-{pid}")]);
    command
}

/// A user, as the system identifies one: the SID on Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserId(pub String);

/// Whether `me` is one of the users whose desktop this is. An installer that
/// was elevated with another account's password runs as that account, and the
/// tools would end up in its profile. No owners means it is not known, which
/// counts as no.
pub fn runs_as_session_user(me: &UserId, session_owners: &[UserId]) -> bool {
    session_owners.contains(me)
}

fn install_tools(install_dir: &Path, timeout: Duration) -> StepOutcome {
    #[cfg(windows)]
    if !windows::is_session_user() {
        return StepOutcome::Skipped {
            why: NOT_THE_SESSION_USER.to_string(),
        };
    }
    let suite = install_dir.join(format!("TriageSuite{}", std::env::consts::EXE_SUFFIX));
    run_tools_install(&suite, timeout)
}

fn post_install(install_dir: &Path, timeout: Duration) {
    let outcome = install_tools(install_dir, timeout);
    say(&result_text(&outcome, not_installed, timeout));
    if let Some(text) = shadowing_text(&machine_path(), install_dir) {
        say(&text);
    }
}

/// The tools that are not in this user's tools folder, by the lookup of
/// `tools status`.
fn not_installed() -> Vec<Tool> {
    let defaults = ResolvedConfig::default();
    let managed = |tool: &Tool| {
        registry::get(tool.key())
            .and_then(|entry| find_bin(entry, &defaults))
            .is_some_and(|bin| bin.source == BinSource::Managed)
    };
    TOOLS.into_iter().filter(|tool| !managed(tool)).collect()
}

/// What to tell the user. `missing` looks up which tools are not installed
/// after the step: one of the two can fail alone, and a failed update leaves
/// the old version in place, so the exit code does not say which.
fn result_text(
    outcome: &StepOutcome,
    missing: impl FnOnce() -> Vec<Tool>,
    timeout: Duration,
) -> String {
    let result = match outcome {
        // It did not run, and this may be another user than the one who
        // installs. Even a lookup would tidy up in that user's tools folder.
        StepOutcome::Skipped { why } => {
            return format!("Hayabusa and Takajo were not installed: {why}\nInstall them {LATER}");
        }
        StepOutcome::Installed => ".".to_string(),
        StepOutcome::Failed { code: Some(code) } => {
            format!(" (TriageSuite tools install ended with exit code {code}).")
        }
        StepOutcome::Failed { code: None } => {
            " (TriageSuite tools install did not start or was stopped).".to_string()
        }
        StepOutcome::TimedOut => {
            // No lookup either: it would tidy up in the tools folder, where
            // something that was killed may still be about to end.
            return format!(
                "Installing Hayabusa and Takajo did not finish within {} seconds and was stopped.\n\
                 Install them {LATER}",
                timeout.as_secs()
            );
        }
    };
    match missing()[..] {
        [] if *outcome == StepOutcome::Installed => "Hayabusa and Takajo installed.".to_string(),
        [] => format!(
            "Hayabusa and Takajo are installed, but may not be up to date{result}\nUpdate them {LATER}"
        ),
        [Tool::Hayabusa] => format!("Hayabusa was not installed{result}\nInstall it {LATER}"),
        // After a success too: some platforms have no Takajo.
        [Tool::Takajo] => format!("Takajo was not installed{result}\nInstall it {LATER}"),
        _ => format!("Hayabusa and Takajo were not installed{result}\nInstall them {LATER}"),
    }
}

/// What to tell the user if a new prompt would start a `TriageSuite` other
/// than the one in `install_dir`.
fn shadowing_text(path: &str, install_dir: &Path) -> Option<String> {
    let found = first_on_path(path, "TriageSuite", EXTENSIONS)?;
    let resolved = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if resolved(&found).starts_with(resolved(install_dir)) {
        return None;
    }
    Some(format!(
        "Another TriageSuite comes first on PATH: {}. Remove it, or put {} ahead of it.",
        found.display(),
        install_dir.display()
    ))
}

/// The `PATH` that a new prompt starts with. This process still has the one
/// from before the installation. What cannot be read is left out.
#[cfg(windows)]
pub fn machine_path() -> String {
    let path = [windows::system_path(), windows::user_path()]
        .into_iter()
        .flatten()
        .filter(|path| !path.is_empty())
        .collect::<Vec<_>>()
        .join(";");
    expand(&path, |name| std::env::var(name).ok())
}

#[cfg(not(windows))]
pub fn machine_path() -> String {
    path_from_files(Path::new("/etc/paths"), Path::new("/etc/paths.d"))
}

/// `path` with each `%NAME%` that `lookup` knows replaced by its value.
#[cfg(any(windows, test))]
fn expand(path: &str, lookup: impl Fn(&str) -> Option<String>) -> String {
    let mut expanded = String::new();
    let mut rest = path;
    while let Some((before, after)) = rest.split_once('%') {
        expanded.push_str(before);
        match after.split_once('%') {
            Some((name, after_name)) if lookup(name).is_some() => {
                expanded.push_str(&lookup(name).unwrap_or_default());
                rest = after_name;
            }
            // Not a variable. The next `%` may still start one.
            _ => {
                expanded.push('%');
                rest = after;
            }
        }
    }
    expanded.push_str(rest);
    expanded
}

/// The `PATH` that macOS's `path_helper` builds: the lines of `paths`, then
/// those of each file in `dir`, in name order.
#[cfg(any(not(windows), test))]
fn path_from_files(paths: &Path, dir: &Path) -> String {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|entry| Some(entry.ok()?.path()))
        .collect();
    files.sort();
    files.insert(0, paths.to_path_buf());
    let texts: Vec<String> = files
        .iter()
        .filter_map(|file| std::fs::read_to_string(file).ok())
        .collect();
    texts
        .iter()
        .flat_map(|text| text.lines())
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(windows)]
mod windows {
    use super::{runs_as_session_user, UserId};
    use std::ffi::OsString;
    use std::io;
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    use winreg::enums::{
        RegType, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE,
    };
    use winreg::types::{FromRegValue, ToRegValue};
    use winreg::{RegKey, RegValue};

    const SYSTEM_ENVIRONMENT: &str =
        r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

    /// Write what `change` makes of the system `PATH`. False when it has
    /// nothing to change, and then nothing is written.
    pub(super) fn change_system_path(
        change: impl FnOnce(&str) -> Option<String>,
    ) -> io::Result<bool> {
        let key = RegKey::predef(HKEY_LOCAL_MACHINE)
            .open_subkey_with_flags(SYSTEM_ENVIRONMENT, KEY_QUERY_VALUE | KEY_SET_VALUE)?;
        let Some(changed) = change(&path_text(&key.get_raw_value("Path")?)?) else {
            return Ok(false);
        };
        key.set_raw_value("Path", &path_value(&changed))?;
        Ok(true)
    }

    pub(super) fn system_path() -> io::Result<String> {
        read_path(&RegKey::predef(HKEY_LOCAL_MACHINE), SYSTEM_ENVIRONMENT)
    }

    pub(super) fn user_path() -> io::Result<String> {
        read_path(&RegKey::predef(HKEY_CURRENT_USER), "Environment")
    }

    fn read_path(root: &RegKey, key: &str) -> io::Result<String> {
        let key = root.open_subkey_with_flags(key, KEY_QUERY_VALUE)?;
        path_text(&key.get_raw_value("Path")?)
    }

    /// Strict, where `winreg` would replace what is not valid UTF-16 in a
    /// `String`: this text is written back.
    pub(super) fn path_text(value: &RegValue) -> io::Result<String> {
        OsString::from_reg_value(value)?.into_string().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "the value is not valid Unicode")
        })
    }

    pub(super) fn path_value(path: &str) -> RegValue<'static> {
        RegValue {
            bytes: path.to_reg_value().bytes.into_owned().into(),
            vtype: RegType::REG_EXPAND_SZ,
        }
    }

    /// Whether this process runs as the user of the desktop it was started
    /// from: the owner of the `explorer.exe` in the same session. One in
    /// another session does not count, since an administrator who is signed in
    /// there as well may only have lent their password here.
    pub(super) fn is_session_user() -> bool {
        let mut system = System::new();
        system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_user(UpdateKind::Always),
        );
        let user = |process: &sysinfo::Process| Some(UserId(process.user_id()?.to_string()));
        let Some(this) = system.process(Pid::from_u32(std::process::id())) else {
            return false;
        };
        let (Some(me), Some(session)) = (user(this), this.session_id()) else {
            return false;
        };
        let owners: Vec<UserId> = system
            .processes()
            .values()
            .filter(|process| process.name().eq_ignore_ascii_case("explorer.exe"))
            .filter(|process| process.session_id() == Some(session))
            .filter_map(user)
            .collect();
        runs_as_session_user(&me, &owners)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    use tempfile::TempDir;
    use triage_testkit::fake_github::fake_tool_path;

    const OURS: &str = r"C:\Program Files\TriageSuite";

    #[test]
    fn adding_keeps_every_other_entry_as_it_was() {
        assert_eq!(path_with_entry("", OURS).as_deref(), Some(OURS));
        for current in [r"%SystemRoot%\system32;C:\x;", r"a;;%SystemRoot%\system32;"] {
            assert_eq!(
                path_with_entry(current, OURS),
                Some(format!("{current}{OURS}"))
            );
        }
        assert_eq!(
            path_with_entry(r"C:\x", OURS),
            Some(format!(r"C:\x;{OURS}"))
        );
    }

    #[test]
    fn an_entry_that_is_there_is_not_added_again() {
        for there in [OURS.to_string(), format!(r"{OURS}\").to_uppercase()] {
            assert_eq!(path_with_entry(&there, OURS), None);
            assert_eq!(path_with_entry(&format!("a;{there};b"), OURS), None);
        }
        let below = format!(r"{OURS}\docs");
        assert!(path_with_entry(&below, OURS).is_some());
    }

    #[test]
    fn removing_takes_out_our_entry_only() {
        let current = r"a;C:\Program Files\TriageSuite\;b;;c";
        assert_eq!(path_without_entry(current, OURS).as_deref(), Some("a;b;;c"));
        let twice = format!(r"{OURS};%SystemRoot%\system32;{};", OURS.to_lowercase());
        assert_eq!(
            path_without_entry(&twice, OURS).as_deref(),
            Some(r"%SystemRoot%\system32;")
        );
        assert_eq!(path_without_entry(OURS, OURS).as_deref(), Some(""));
        for absent in ["", "a;;b;", r"C:\Program Files\TriageSuite\docs"] {
            assert_eq!(path_without_entry(absent, OURS), None);
        }
    }

    #[cfg(windows)]
    #[test]
    fn only_the_full_path_of_one_folder_can_be_on_path() {
        assert!(can_be_on_path(OURS));
        for dir in ["", "x", r"\x", r"C:x", r"C:\x;C:\y"] {
            assert!(!can_be_on_path(dir), "{dir}");
        }
    }

    #[test]
    fn entries_are_the_same_whatever_their_case_and_one_trailing_backslash() {
        assert!(same_entry(OURS, r"c:\PROGRAM files\triagesuite\"));
        assert!(!same_entry(OURS, r"C:\Program Files\TriageSuite\\"));
        assert!(!same_entry(r"%ProgramFiles%\TriageSuite", OURS));
    }

    #[test]
    fn the_first_match_on_path_wins() {
        let td = TempDir::new().unwrap();
        let (a, b, c) = (
            td.path().join("a"),
            td.path().join("b"),
            td.path().join("c"),
        );
        for dir in [&a, &b, &c] {
            fs::create_dir(dir).unwrap();
        }
        fs::write(b.join("TriageSuite.exe"), "").unwrap();
        fs::write(b.join("TriageSuite.cmd"), "").unwrap();
        fs::write(c.join("TriageSuite.com"), "").unwrap();
        let path = std::env::join_paths([&a, &b, &c]).unwrap();
        let path = path.to_str().unwrap();
        assert_eq!(
            first_on_path(path, "TriageSuite", &[".com", ".exe", ".cmd"]),
            Some(b.join("TriageSuite.exe"))
        );
        assert_eq!(
            first_on_path(path, "TriageSuite", &[".cmd", ".exe"]),
            Some(b.join("TriageSuite.cmd"))
        );
        assert_eq!(first_on_path(path, "TriageSuite", &[".bat"]), None);
    }

    /// Cargo runs this in the package's folder, where an empty entry would
    /// find `Cargo.toml` if it meant the current directory.
    #[test]
    fn an_entry_that_is_not_absolute_is_not_searched() {
        assert!(Path::new("Cargo.toml").is_file());
        let path = std::env::join_paths(["", "."]).unwrap();
        assert_eq!(
            first_on_path(path.to_str().unwrap(), "Cargo", &[".toml"]),
            None
        );
    }

    #[test]
    fn only_an_owner_of_the_session_counts_as_its_user() {
        let [me, other] = ["S-1-5-21-1", "S-1-5-21-2"].map(|sid| UserId(sid.to_string()));
        assert!(runs_as_session_user(&me, &[other.clone(), me.clone()]));
        assert!(!runs_as_session_user(&me, &[]));
        assert!(!runs_as_session_user(&me, &[other]));
    }

    /// The fake tool in the place of `TriageSuite`, in a folder with a space.
    fn fake_suite(td: &TempDir) -> PathBuf {
        let dir = td.path().join("Program Files");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("calls.log"), "").unwrap();
        let suite = dir.join(format!("hayabusa{}", std::env::consts::EXE_SUFFIX));
        fs::copy(fake_tool_path(), &suite).unwrap();
        suite
    }

    #[test]
    fn the_exit_code_of_tools_install_decides() {
        let td = TempDir::new().unwrap();
        let suite = fake_suite(&td);
        let timeout = Duration::from_secs(60);
        fs::write(suite.with_file_name("exit-code"), "0").unwrap();
        assert_eq!(run_tools_install(&suite, timeout), StepOutcome::Installed);
        fs::write(suite.with_file_name("exit-code"), "1").unwrap();
        assert_eq!(
            run_tools_install(&suite, timeout),
            StepOutcome::Failed { code: Some(1) }
        );
        let calls = fs::read_to_string(suite.with_file_name("calls.log")).unwrap();
        assert_eq!(calls, "tools\ntools\n");
    }

    #[test]
    fn a_suite_that_is_not_there_is_a_failure() {
        let td = TempDir::new().unwrap();
        let suite = td.path().join("TriageSuite");
        let timeout = Duration::from_secs(60);
        let failed = StepOutcome::Failed { code: None };
        let mut said = Vec::new();
        assert_eq!(run_tools_install_with(&suite, timeout, &mut said), failed);
        let said = String::from_utf8(said).unwrap();
        assert!(
            said.starts_with(&format!("{}: ", suite.display())),
            "{said}"
        );
        // A pipe that nobody reads: every write fails.
        let mut closed: &mut [u8] = &mut [];
        assert_eq!(run_tools_install_with(&suite, timeout, &mut closed), failed);
    }

    #[test]
    fn a_hanging_tools_install_is_killed_at_the_timeout() {
        let td = TempDir::new().unwrap();
        let suite = fake_suite(&td);
        fs::write(suite.with_file_name("hang"), "").unwrap();
        let started = Instant::now();
        assert_eq!(
            run_tools_install(&suite, Duration::from_secs(2)),
            StepOutcome::TimedOut
        );
        assert!(started.elapsed() < Duration::from_secs(10));
        let calls = fs::read_to_string(suite.with_file_name("calls.log")).unwrap();
        assert_eq!(calls, "tools\n", "it was started");
        assert!(!is_running(&suite));
    }

    /// Hayabusa, which `tools install` starts to update its rules, must not go
    /// on changing them after the step was given up.
    #[test]
    fn what_a_hanging_tools_install_started_is_killed_too() {
        let td = TempDir::new().unwrap();
        let suite = fake_suite(&td);
        // It starts itself once more, and that one runs for a minute.
        fs::write(suite.with_file_name("hold-pipes"), "").unwrap();
        fs::write(suite.with_file_name("hang"), "").unwrap();
        assert_eq!(
            run_tools_install(&suite, Duration::from_secs(3)),
            StepOutcome::TimedOut
        );
        let calls = fs::read_to_string(suite.with_file_name("calls.log")).unwrap();
        assert_eq!(calls.lines().count(), 2, "both were started: {calls:?}");
        // Only the one that was started here is waited for.
        let killed = Instant::now();
        while is_running(&suite) {
            assert!(killed.elapsed() < Duration::from_secs(10), "still running");
            std::thread::sleep(POLL);
        }
    }

    fn is_running(exe: &Path) -> bool {
        let exe = exe.canonicalize().unwrap();
        let mut system = System::new();
        system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
        );
        let found = system
            .processes()
            .values()
            .filter_map(|process| process.exe()?.canonicalize().ok())
            .any(|running| running == exe);
        found
    }

    #[test]
    fn every_result_but_success_says_how_to_install_later() {
        let timeout = Duration::from_secs(600);
        let later = "later from OxideLens Settings, with TriageSuite tools install, or offline with TriageSuite tools install --from <zip>.";
        assert_eq!(
            result_text(&StepOutcome::Installed, Vec::new, timeout),
            "Hayabusa and Takajo installed."
        );
        let skipped = StepOutcome::Skipped {
            why: NOT_THE_SESSION_USER.to_string(),
        };
        for (outcome, line) in [
            (
                skipped,
                "Hayabusa and Takajo were not installed: this installer is not running as the signed-in user.",
            ),
            (
                StepOutcome::Failed { code: Some(3) },
                "Hayabusa and Takajo were not installed (TriageSuite tools install ended with exit code 3).",
            ),
            (
                StepOutcome::Failed { code: None },
                "Hayabusa and Takajo were not installed (TriageSuite tools install did not start or was stopped).",
            ),
            (
                StepOutcome::TimedOut,
                "Installing Hayabusa and Takajo did not finish within 600 seconds and was stopped.",
            ),
        ] {
            assert_eq!(
                result_text(&outcome, || TOOLS.to_vec(), timeout),
                format!("{line}\nInstall them {later}")
            );
        }
        let failed = StepOutcome::Failed { code: Some(3) };
        let why = "(TriageSuite tools install ended with exit code 3).";
        for (missing, line, advice) in [
            (
                &[Tool::Hayabusa][..],
                "Hayabusa was not installed",
                "Install it",
            ),
            (&[Tool::Takajo], "Takajo was not installed", "Install it"),
            (
                &[],
                "Hayabusa and Takajo are installed, but may not be up to date",
                "Update them",
            ),
        ] {
            assert_eq!(
                result_text(&failed, || missing.to_vec(), timeout),
                format!("{line} {why}\n{advice} {later}")
            );
        }
        assert_eq!(
            result_text(&StepOutcome::Installed, || vec![Tool::Takajo], timeout),
            format!("Takajo was not installed.\nInstall it {later}")
        );
    }

    /// Opening a tools folder finishes what a killed install left in it. A
    /// skipped step may run as another user, whose folder is not ours to tidy.
    /// After a timeout, something that was killed may not be gone yet. The test
    /// starts itself again for each outcome, with a folder of its own.
    #[test]
    fn a_step_that_was_skipped_or_timed_out_leaves_the_tools_folder_alone() {
        const OUTCOME: &str = "SETUP_TEST_OUTCOME";
        if let Ok(outcome) = std::env::var(OUTCOME) {
            let outcome = match outcome.as_str() {
                "skipped" => StepOutcome::Skipped {
                    why: NOT_THE_SESSION_USER.to_string(),
                },
                "timed out" => StepOutcome::TimedOut,
                _ => StepOutcome::Failed { code: Some(3) },
            };
            result_text(&outcome, not_installed, Duration::from_secs(600));
            return;
        }
        // Whether a version that an interrupted reinstall set aside is still
        // aside, or was put back.
        let still_aside = |outcome: &str| {
            let td = TempDir::new().unwrap();
            let hayabusa = td.path().join("hayabusa");
            let aside = hayabusa.join(".replaced-4.5.2");
            fs::create_dir_all(&aside).unwrap();
            fs::write(aside.join("kept"), "").unwrap();
            let output = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "--nocapture"])
                .arg("setup_cmd::tests::a_step_that_was_skipped_or_timed_out_leaves_the_tools_folder_alone")
                .env(OUTCOME, outcome)
                .env("TRIAGE_TOOLS_DIR", td.path())
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let said = String::from_utf8_lossy(&output.stdout);
            assert!(said.contains("1 passed"), "{said}");
            let put_back = hayabusa.join("4.5.2").join("kept").is_file();
            assert_ne!(aside.join("kept").is_file(), put_back);
            !put_back
        };
        assert!(!still_aside("failed"), "a lookup would be noticed");
        assert!(still_aside("skipped"));
        assert!(still_aside("timed out"));
    }

    #[test]
    fn another_suite_earlier_on_path_is_named() {
        let td = TempDir::new().unwrap();
        let [old, ours] = ["old", "Program Files"].map(|name| {
            let dir = td.path().join(name);
            fs::create_dir(&dir).unwrap();
            fs::write(dir.join("TriageSuite.exe"), "").unwrap();
            fs::write(dir.join("TriageSuite"), "").unwrap();
            dir
        });
        let path = |dirs: [&Path; 2]| {
            let joined = std::env::join_paths(dirs).unwrap();
            joined.into_string().unwrap()
        };
        let text = shadowing_text(&path([&old, &ours]), &ours).unwrap();
        let found = old.join(format!("TriageSuite{}", std::env::consts::EXE_SUFFIX));
        assert_eq!(
            text,
            format!(
                "Another TriageSuite comes first on PATH: {}. Remove it, or put {} ahead of it.",
                found.display(),
                ours.display()
            )
        );
        assert_eq!(shadowing_text(&path([&ours, &old]), &ours), None);
        // The same folder, spelled another way.
        let spelled = old.join("..").join("Program Files");
        assert_eq!(shadowing_text(&path([&spelled, &old]), &ours), None);
        assert_eq!(shadowing_text("", &ours), None);
    }

    #[test]
    fn variables_in_path_are_expanded_and_unknown_ones_kept() {
        let lookup = |name: &str| (name == "SystemRoot").then(|| r"C:\Windows".to_string());
        assert_eq!(
            expand(r"%SystemRoot%\system32;%Nope%\x;100%;%SystemRoot%", lookup),
            r"C:\Windows\system32;%Nope%\x;100%;C:\Windows"
        );
    }

    #[test]
    fn the_paths_files_are_read_the_way_path_helper_does() {
        let td = TempDir::new().unwrap();
        let (paths, dir) = (td.path().join("paths"), td.path().join("paths.d"));
        assert_eq!(path_from_files(&paths, &dir), "");
        fs::write(&paths, "/usr/local/bin\n/usr/bin\n\n").unwrap();
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("triagesuite"), "/usr/local/triagesuite/bin").unwrap();
        fs::write(dir.join("10-other"), "/opt/other\n").unwrap();
        assert_eq!(
            path_from_files(&paths, &dir),
            "/usr/local/bin:/usr/bin:/opt/other:/usr/local/triagesuite/bin"
        );
    }

    /// The conversions only: no test opens the registry's `Path`.
    #[cfg(windows)]
    mod registry_value {
        use super::super::windows::{path_text, path_value};
        use winreg::enums::RegType::{REG_BINARY, REG_EXPAND_SZ, REG_SZ};
        use winreg::RegValue;

        fn value(words: &[u16], vtype: winreg::enums::RegType) -> RegValue<'static> {
            let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
            RegValue {
                bytes: bytes.into(),
                vtype,
            }
        }

        #[test]
        fn is_written_as_an_expandable_string() {
            let path = r"%SystemRoot%\system32;C:\Ana María;";
            let written = path_value(path);
            assert_eq!(written.vtype, REG_EXPAND_SZ);
            assert!(written.bytes.ends_with(&[b';', 0, 0, 0]));
            assert_eq!(path_text(&written).unwrap(), path);
        }

        /// Written back, such a value would not be what it was.
        #[test]
        fn is_refused_when_it_cannot_be_kept_as_it_is() {
            assert!(path_text(&value(&[0x61, 0xD800, 0], REG_EXPAND_SZ)).is_err());
            assert!(path_text(&value(&[0x61, 0], REG_BINARY)).is_err());
            assert_eq!(path_text(&value(&[0x61, 0], REG_SZ)).unwrap(), "a");
        }
    }
}
