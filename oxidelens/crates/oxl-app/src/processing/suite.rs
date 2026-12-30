//! Asking the TriageSuite binary about itself, a config and a capture,
//! before anything is run: `capabilities --json`, `config check --json` and
//! `validate --json` (`docs/tools/TriageSuite.md`). Its `tools` commands
//! are `processing::tools`'.
//!
//! The binary is started with an argument vector, never through a shell,
//! with no console window on Windows (`CREATE_NO_WINDOW`), its stdin closed,
//! and a time limit (ruling P8): a binary that does not answer in time is
//! killed, and that is a plain message, not a panic. What it prints is
//! capped at `MAX_OUTPUT_BYTES` before it is parsed, and each report's
//! decoder is total: every field is optional or defaulted, and fields and
//! codes this build does not know are ignored.

use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The oldest suite protocol (`capabilities`' `protocol`) this build reads.
pub const MIN_PROTOCOL: u32 = 1;
/// How long `capabilities` gets (P8).
pub const CAPABILITIES_TIMEOUT: Duration = Duration::from_secs(10);
/// How long `config check` gets (P8): it runs each tool's `--version`, at up
/// to 10 s each.
pub const CONFIG_CHECK_TIMEOUT: Duration = Duration::from_secs(60);
/// How long `validate` gets (P8).
pub const VALIDATE_TIMEOUT: Duration = Duration::from_secs(120);
/// The most a check may print on stdout or stderr; more is a failure.
pub const MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// The commands, `run` flags and `validate` flags a binary must list in its
/// capabilities, beside `MIN_PROTOCOL`: what the app runs it with. A build
/// without one of them is too old.
pub const REQUIRED_COMMANDS: &[&str] = &["run", "validate", "config check", "capabilities"];
pub const REQUIRED_RUN_FLAGS: &[&str] = &["progress-json", "cancel-on-stdin-eof"];
pub const REQUIRED_VALIDATE_FLAGS: &[&str] = &["json"];
/// The command that tells a suite with the `tools` commands, and with a
/// `config check` that needs no TOML: one release added them all.
const TOOLS_COMMAND: &str = "tools install";

/// The TriageSuite binary and the environment it runs with. Tests add
/// variables here (`env`) rather than to the app's own environment, which
/// every test thread shares.
#[derive(Debug, Clone)]
pub struct Suite {
    binary: PathBuf,
    env: Vec<(OsString, OsString)>,
}

impl Suite {
    pub fn new(binary: impl Into<PathBuf>) -> Suite {
        Suite {
            binary: binary.into(),
            env: Vec::new(),
        }
    }

    /// Run the binary with `key` set to `value` in its environment.
    pub fn env(mut self, key: impl Into<OsString>, value: impl Into<OsString>) -> Suite {
        self.env.push((key.into(), value.into()));
        self
    }

    pub fn binary(&self) -> &Path {
        &self.binary
    }

    /// The binary as a `Command` with `args`: an argument vector, the
    /// suite's environment, and no console window on Windows. Stdio is the
    /// caller's to set.
    pub fn command<I, S>(&self, args: I) -> Command
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut cmd = Command::new(&self.binary);
        cmd.args(args);
        for (k, v) in &self.env {
            cmd.env(k, v);
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
        cmd
    }
}

/// `CREATE_NO_WINDOW` (winbase.h): the child gets no console.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Start `cmd` as the first process of its own job object (Windows) or
/// process group (unix), so `GroupChild::kill` takes everything it started
/// too. On Windows the job is kill-on-close (`kill_on_drop`): when the
/// `GroupChild` is dropped, or this process ends, whatever is left in the
/// job is killed. `group_spawn()` alone does not set that. The group
/// builder sets the creation flags itself, replacing any set on `cmd`, so
/// `CREATE_NO_WINDOW` is given to it again here. On unix nothing is killed
/// on drop; the runner does that (`runner::RunHandle`).
pub fn spawn_group(cmd: &mut Command) -> std::io::Result<command_group::GroupChild> {
    use command_group::CommandGroup;
    #[cfg(windows)]
    {
        cmd.group()
            .kill_on_drop(true)
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
    }
    #[cfg(not(windows))]
    {
        cmd.group_spawn()
    }
}

/// What `capabilities` said about a binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct BinaryCheck {
    /// The binary answered, speaks `MIN_PROTOCOL` or later and offers what
    /// the app runs it with.
    pub ok: bool,
    pub version: Option<String>,
    pub protocol: Option<u32>,
    /// It can install Hayabusa and Takajo and check a run without a TOML;
    /// `false` for a suite from before the `tools` commands, and for one that
    /// is not ok.
    pub tools: bool,
    /// Why it is not ok; `null` when it is.
    pub message: Option<String>,
}

/// A finding's severity, as `config check` reports it; `unknown` for a
/// value this build does not know.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(rename_all = "snake_case")]
pub enum ConfigSeverity {
    Error,
    Warning,
    Info,
    #[default]
    #[serde(other)]
    Unknown,
}

/// One `config check` finding.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(default)]
pub struct ConfigFinding {
    pub severity: ConfigSeverity,
    /// The suite's stable code (`bin_not_found`, `threads_zero`, ...), kept
    /// as text: a code this build does not know is shown, not refused.
    pub code: String,
    pub tool: Option<String>,
    pub key: Option<String>,
    pub message: String,
}

/// One external tool as `config check` resolved it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(default)]
pub struct ConfigTool {
    pub tool: String,
    pub enabled: bool,
    pub bin: Option<String>,
    /// `null` when `bin` is, and from a suite that does not say.
    pub bin_source: Option<BinSource>,
    pub version: Option<String>,
    pub rules: Option<String>,
    pub rules_newest_utc: Option<String>,
}

/// Where the suite found a tool's binary; `unknown` for a value this build
/// does not know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(rename_all = "snake_case")]
pub enum BinSource {
    /// The TOML names it.
    Config,
    /// `tools install` installed it.
    Managed,
    /// It is on `PATH`.
    Path,
    #[serde(other)]
    Unknown,
}

/// `config check --json`'s report (the suite's `CheckReport`), every field
/// optional or defaulted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(default)]
pub struct ConfigReport {
    /// `null` when the suite's defaults were checked.
    pub config: Option<String>,
    pub profile: Option<String>,
    /// The TOML's profile names, sorted.
    pub profiles: Vec<String>,
    pub findings: Vec<ConfigFinding>,
    pub tools: Vec<ConfigTool>,
}

/// One capture `validate --json` checked.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(default)]
pub struct CaptureCheck {
    pub path: String,
    pub host: Option<String>,
    /// `false` when the field is missing: only a capture the suite calls
    /// valid is.
    pub valid: bool,
    pub reason: Option<String>,
}

/// `validate --json`'s report: one verdict per capture the input expands to.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(default)]
pub struct ValidateReport {
    pub captures: Vec<CaptureCheck>,
}

/// What a check printed, and how it exited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// `None` when it was ended by a signal.
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// The too-old copy (Global Constraints).
pub fn too_old(path: &Path) -> String {
    format!(
        "TriageSuite at {} is too old for this OxideLens; rebuild it",
        path.display()
    )
}

/// Run `cmd` to its end within `timeout`, its stdin closed and its output
/// collected up to `MAX_OUTPUT_BYTES` each. A child still running at the
/// deadline is killed, with whatever it started (`spawn_group`). The error
/// is a phrase that follows the binary's name ("did not answer within
/// 10 s").
pub fn output_within(cmd: Command, timeout: Duration) -> Result<Output, String> {
    output_with_progress(cmd, timeout, &mut |_| {})
}

/// `output_within`, giving `progress` each line of stderr as it is printed:
/// trimmed, cut to `MAX_PROGRESS_CHARS`, and not when it is blank. No line
/// past `MAX_OUTPUT_BYTES` is given, nor one that `progress` has not got to
/// `PIPE_GRACE` after the child ended.
pub(super) fn output_with_progress(
    mut cmd: Command,
    timeout: Duration,
    progress: &mut dyn FnMut(&str),
) -> Result<Output, String> {
    // In its own job or group: a check killed at its deadline takes what it
    // started with it, so no grandchild keeps the pipes (and the threads
    // reading them) alive.
    let mut child = spawn_group(
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )
    .map_err(|e| format!("could not be started: {e}"))?;
    // Each pipe is read on its own thread, so a child filling one while we
    // wait on the other cannot stall, and a pipe a grandchild still holds
    // open cannot hold the answer past `PIPE_GRACE`.
    // The lines have a channel of their own: however many wait there, what was
    // read whole can be taken.
    let (tx, rx) = mpsc::channel();
    let (line_tx, lines) = mpsc::channel();
    if let Some(pipe) = child.inner().stdout.take() {
        let tx = tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send((Pipe::Stdout, read_capped(pipe, |_| {})));
        });
    }
    if let Some(pipe) = child.inner().stderr.take() {
        std::thread::spawn(move || {
            let read = read_capped(pipe, move |line| {
                let _ = line_tx.send(line);
            });
            let _ = tx.send((Pipe::Stderr, read));
        });
    }
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("did not answer within {}", seconds(timeout)));
            }
            Ok(None) => match lines.recv_timeout(POLL) {
                Ok(line) => progress(&line),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                // It closed its stderr and runs on.
                Err(mpsc::RecvTimeoutError::Disconnected) => std::thread::sleep(POLL),
            },
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("could not be waited on: {e}"));
            }
        }
    };
    let pipe_deadline = Instant::now() + PIPE_GRACE;
    let left = || pipe_deadline.saturating_duration_since(Instant::now());
    // A receive with no time left still gives what is queued, so the deadline
    // is looked at before each line.
    while !left().is_zero() {
        match lines.recv_timeout(left()) {
            Ok(line) => progress(&line),
            Err(_) => break,
        }
    }
    let (mut stdout, mut stderr) = (None, None);
    while stdout.is_none() || stderr.is_none() {
        // At most two messages, which are taken even with no time left.
        match rx.recv_timeout(left()) {
            Ok((Pipe::Stdout, read)) => stdout = Some(read),
            Ok((Pipe::Stderr, read)) => stderr = Some(read),
            Err(_) => break,
        }
    }
    let take = |pipe: Option<std::io::Result<Vec<u8>>>, name: &str| match pipe {
        Some(Ok(bytes)) if bytes.len() <= MAX_OUTPUT_BYTES => Ok(bytes),
        Some(Ok(_)) => Err(format!(
            "printed more than {} MiB on {name}",
            MAX_OUTPUT_BYTES / (1024 * 1024)
        )),
        Some(Err(e)) => Err(format!("could not be read ({name}: {e})")),
        None => Err(format!("exited but kept its {name} open")),
    };
    Ok(Output {
        code: status.code(),
        stdout: take(stdout, "stdout")?,
        stderr: take(stderr, "stderr")?,
    })
}

/// How often a running check is looked at.
const POLL: Duration = Duration::from_millis(20);
/// How long a check's output, and the telling of its progress, may lag its
/// exit.
const PIPE_GRACE: Duration = Duration::from_secs(2);

/// Which of a child's pipes was read to its end.
enum Pipe {
    Stdout,
    Stderr,
}

/// Everything `pipe` gives, up to one byte over `MAX_OUTPUT_BYTES` (which
/// says it was over); the rest is read and dropped, so the child never
/// blocks on a full pipe. `on_line` gets each line of what is kept, as
/// `output_with_progress` says.
fn read_capped(mut pipe: impl Read, mut on_line: impl FnMut(String)) -> std::io::Result<Vec<u8>> {
    let mut tell = |line: &[u8]| {
        let line = shortened(&String::from_utf8_lossy(line), MAX_PROGRESS_CHARS);
        if !line.is_empty() {
            on_line(line);
        }
    };
    let mut kept: Vec<u8> = Vec::new();
    let mut line_start = 0;
    let mut chunk = [0; 8192];
    loop {
        let n = match pipe.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let from = kept.len();
        let room = MAX_OUTPUT_BYTES + 1 - from;
        kept.extend_from_slice(&chunk[..n.min(room)]);
        for at in from..kept.len() {
            if kept[at] == b'\n' {
                tell(&kept[line_start..at]);
                line_start = at + 1;
            }
        }
    }
    tell(&kept[line_start..]);
    Ok(kept)
}

/// The most of a progress line that is handed on.
const MAX_PROGRESS_CHARS: usize = 300;

/// `text` without the space around it, cut to `max` characters.
pub(super) fn shortened(text: &str, max: usize) -> String {
    text.trim().chars().take(max).collect()
}

/// A timeout as the message gives it: whole seconds, or milliseconds when it
/// is not whole.
fn seconds(d: Duration) -> String {
    if d.subsec_millis() == 0 {
        format!("{} s", d.as_secs())
    } else {
        format!("{} ms", d.as_millis())
    }
}

/// The first line of what a check printed on stderr, bounded, to say why it
/// failed; empty when it printed nothing.
fn first_line(stderr: &[u8]) -> String {
    let text = String::from_utf8_lossy(stderr);
    let line = text.lines().map(str::trim).find(|l| !l.is_empty());
    match line {
        Some(line) => format!(": {}", shortened(line, 300)),
        None => String::new(),
    }
}

/// `capabilities --json`, judged (`judge_capabilities`).
pub fn check_binary(suite: &Suite) -> BinaryCheck {
    match output_within(
        suite.command(["capabilities", "--json"]),
        CAPABILITIES_TIMEOUT,
    ) {
        Ok(out) => judge_capabilities(suite.binary(), out.code, &out.stdout),
        Err(why) => BinaryCheck {
            ok: false,
            version: None,
            protocol: None,
            tools: false,
            message: Some(format!("TriageSuite at {} {why}", suite.binary().display())),
        },
    }
}

/// What `capabilities --json` prints (`docs/tools/TriageSuite.md`), with
/// every field defaulted.
#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Capabilities {
    protocol: Option<u32>,
    version: Option<String>,
    commands: Vec<String>,
    run_flags: Vec<String>,
    validate_flags: Vec<String>,
}

/// What a binary at `path` that exited with `code` and printed `stdout` to
/// `capabilities --json` is: ok; too old (a protocol under `MIN_PROTOCOL`,
/// a required command or flag missing, or no `capabilities` command at all,
/// which clap refuses with exit 2); or not answering as the suite does.
pub fn judge_capabilities(path: &Path, code: Option<i32>, stdout: &[u8]) -> BinaryCheck {
    let fail = |version, protocol, message| BinaryCheck {
        ok: false,
        version,
        protocol,
        tools: false,
        message: Some(message),
    };
    let named = path.display();
    match code {
        Some(0) => {}
        Some(2) => return fail(None, None, too_old(path)),
        Some(n) => {
            return fail(
                None,
                None,
                format!("TriageSuite at {named} failed to report its capabilities (exit {n})"),
            )
        }
        None => {
            return fail(
                None,
                None,
                format!("TriageSuite at {named} was stopped before it reported its capabilities"),
            )
        }
    }
    let caps = serde_json::from_slice::<Capabilities>(stdout).ok();
    let Some((caps, protocol)) = caps.and_then(|c| c.protocol.map(|p| (c, p))) else {
        return fail(
            None,
            None,
            format!(
                "TriageSuite at {named} did not answer `capabilities --json` as TriageSuite does; \
                 is it the TriageSuite binary?"
            ),
        );
    };
    let has = |list: &[String], want: &[&str]| want.iter().all(|w| list.iter().any(|l| l == w));
    let current = protocol >= MIN_PROTOCOL
        && has(&caps.commands, REQUIRED_COMMANDS)
        && has(&caps.run_flags, REQUIRED_RUN_FLAGS)
        && has(&caps.validate_flags, REQUIRED_VALIDATE_FLAGS);
    if !current {
        return fail(caps.version, Some(protocol), too_old(path));
    }
    BinaryCheck {
        ok: true,
        tools: has(&caps.commands, &[TOOLS_COMMAND]),
        version: caps.version,
        protocol: Some(protocol),
        message: None,
    }
}

/// The arguments of `config check` for `config`: the options first, each
/// as one `--name=value` element, then `--` and the path, so neither a value
/// nor the path is ever read as a flag. Without a `config` there is no path:
/// the suite checks its defaults, if it has the `tools` commands.
pub fn config_check_args(
    config: Option<&Path>,
    profile: Option<&str>,
    only: &[String],
    skip: &[String],
) -> Vec<OsString> {
    let mut args: Vec<OsString> = ["config", "check", "--json"]
        .iter()
        .map(OsString::from)
        .collect();
    if let Some(profile) = profile {
        args.push(format!("--profile={profile}").into());
    }
    if !only.is_empty() {
        args.push(format!("--only={}", only.join(",")).into());
    }
    if !skip.is_empty() {
        args.push(format!("--skip={}", skip.join(",")).into());
    }
    if let Some(config) = config {
        args.push("--".into());
        args.push(config.into());
    }
    args
}

/// `config check --json` on `config`, as a run with `profile`, `only` and
/// `skip` would see it; without one, on the suite's defaults, which a suite
/// from before the `tools` commands cannot do (an error). A report is an answer whatever it finds (the suite
/// exits 0, 2 or 3 with one); anything else is an error saying why.
pub fn check_config(
    suite: &Suite,
    config: Option<&Path>,
    profile: Option<&str>,
    only: &[String],
    skip: &[String],
) -> Result<ConfigReport, String> {
    if config.is_none() {
        require_tools(suite)?;
    }
    let named = suite.binary().display();
    let cmd = suite.command(config_check_args(config, profile, only, skip));
    let out = output_within(cmd, CONFIG_CHECK_TIMEOUT)
        .map_err(|why| format!("TriageSuite at {named} {why}"))?;
    match (out.code, decode_config_report(&out.stdout)) {
        (Some(0 | 2 | 3), Some(report)) => Ok(report),
        (code, _) => Err(format!(
            "TriageSuite at {named} did not report on the config ({}){}",
            exit_text(code),
            first_line(&out.stderr)
        )),
    }
}

/// `validate --json` on `input`: the input after `--`, so a path that
/// starts with `-` is still the input. The suite exits 0 or 3 with a report.
pub fn validate(suite: &Suite, input: &Path) -> Result<ValidateReport, String> {
    let named = suite.binary().display();
    let args: [&OsStr; 4] = [
        "validate".as_ref(),
        "--json".as_ref(),
        "--".as_ref(),
        input.as_os_str(),
    ];
    let out = output_within(suite.command(args), VALIDATE_TIMEOUT)
        .map_err(|why| format!("TriageSuite at {named} {why}"))?;
    match (out.code, decode_validate_report(&out.stdout)) {
        (Some(0 | 3), Some(report)) => Ok(report),
        (code, _) => Err(format!(
            "TriageSuite at {named} did not report on the capture ({}){}",
            exit_text(code),
            first_line(&out.stderr)
        )),
    }
}

/// Refuses a suite that cannot be asked about its tools. It would answer
/// with a usage error, which says nothing to the analyst.
pub(super) fn require_tools(suite: &Suite) -> Result<(), String> {
    let check = check_binary(suite);
    match check.message {
        Some(why) => Err(why),
        None if check.tools => Ok(()),
        None => Err(format!(
            "TriageSuite at {} does not have the `tools` commands; update it to install \
             Hayabusa and Takajo from here",
            suite.binary().display()
        )),
    }
}

pub(super) fn exit_text(code: Option<i32>) -> String {
    match code {
        Some(n) => format!("exit {n}"),
        None => "stopped by a signal".to_string(),
    }
}

/// `config check --json`'s stdout as a report; `None` when it is not a JSON
/// object of the report's shape. The caller caps it (`MAX_OUTPUT_BYTES`).
pub fn decode_config_report(stdout: &[u8]) -> Option<ConfigReport> {
    decode_object(stdout)
}

/// `validate --json`'s stdout as a report; `None` when it is not one.
pub fn decode_validate_report(stdout: &[u8]) -> Option<ValidateReport> {
    decode_object(stdout)
}

/// `bytes` (surrounding whitespace aside) as a `T`, when they are one JSON
/// object: a defaulted report must not be read from `null` or a number.
pub(super) fn decode_object<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    let start = bytes.iter().position(|b| !b.is_ascii_whitespace())?;
    if bytes[start] != b'{' {
        return None;
    }
    serde_json::from_slice(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use triage_testkit::boundary::assert_total;

    /// Recorded from `TriageSuite config check t.toml --profile quick --json`
    /// (TriageSuite 0.3.0) on a TOML naming missing binaries and
    /// `threads = 0`.
    const RECORDED_REPORT: &str = r#"{"config":"t.toml","profile":"quick","profiles":["quick"],"findings":[{"severity":"error","code":"bin_not_found","tool":"hayabusa","key":"bin","message":"hayabusa binary not found: hayabusa-missing (a run would produce no Hayabusa timeline)"},{"severity":"error","code":"threads_zero","tool":"hayabusa","key":"threads","message":"threads = 0 is passed through as --threads 0, which Hayabusa 4 panics on (\"Worker threads cannot be set to 0\"); omit it to use one worker per core"},{"severity":"warning","code":"bin_not_found","tool":"takajo","key":"bin","message":"takajo binary not found: takajo-missing (a run would skip it)"}],"tools":[{"tool":"hayabusa","enabled":true,"bin":null,"version":null,"rules":null,"rules_newest_utc":null},{"tool":"takajo","enabled":true,"bin":null,"version":null,"rules":null,"rules_newest_utc":null}]}"#;

    /// Recorded from `TriageSuite capabilities --json` (TriageSuite 0.3.0).
    const RECORDED_CAPABILITIES: &str = r#"{"protocol":1,"version":"0.3.0","commands":["run","validate","config check","capabilities","duckdb regenerate"],"run_flags":["progress-json","cancel-on-stdin-eof"],"validate_flags":["json"]}"#;

    const VALIDATE: &str = r#"{"captures":[{"path":"cases/Collection-EMPTY.zip","host":null,"valid":false,"reason":"invalid Zip archive: Could not find EOCD"},{"path":"cases/Collection-WS01","host":"WS01","valid":true,"reason":null}]}"#;

    fn path() -> PathBuf {
        PathBuf::from("C:/tools/TriageSuite.exe")
    }

    /// Gives its text a few bytes at a time, so lines and characters are cut
    /// between reads.
    struct Trickle<'a>(&'a [u8]);

    impl Read for Trickle<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.len().min(3);
            self.0.read(&mut buf[..n])
        }
    }

    #[test]
    fn a_pipe_is_kept_whole_and_told_by_line() {
        let long = "x".repeat(MAX_PROGRESS_CHARS + 1);
        let text = format!("one: Ana María\r\n\n  two \n{long}\nno newline");
        let mut lines = Vec::new();
        let kept = read_capped(Trickle(text.as_bytes()), |line| lines.push(line)).unwrap();
        assert_eq!(kept, text.as_bytes());
        let cut = &long[..MAX_PROGRESS_CHARS];
        assert_eq!(lines, ["one: Ana María", "two", cut, "no newline"]);
    }

    #[test]
    fn a_pipe_is_kept_and_told_only_up_to_the_cap() {
        let mut lines = 0;
        let pipe = std::io::repeat(b'\n').take(MAX_OUTPUT_BYTES as u64);
        let mut pipe = pipe.chain(&b"past the cap\nand on\n"[..]);
        let kept = read_capped(&mut pipe, |_| lines += 1).unwrap();
        assert_eq!(kept.len(), MAX_OUTPUT_BYTES + 1);
        assert_eq!(lines, 1, "the one byte past the cap is all that is told");
        assert_eq!(pipe.read(&mut [0; 1]).unwrap(), 0, "the rest is drained");
    }

    /// 200 lines at 100 ms each would take 20 s to tell. The answer does not
    /// wait for them, and is whole.
    #[test]
    fn untold_lines_do_not_hold_up_the_answer() {
        let d = oxl_fixtures::tempdir().unwrap();
        let script = d.path().join("script.json");
        let lines: Vec<String> = (0..200).map(|n| format!("line {n}")).collect();
        let answer = serde_json::json!({"tools": {"exit": 0, "json": {"a": 1}, "stderr": lines}});
        std::fs::write(&script, answer.to_string()).unwrap();
        let suite = Suite::new(oxl_fake_suite::path()).env("OXL_FAKE_SUITE_SCRIPT", script);
        let mut told = 0;
        let started = Instant::now();
        let out = output_with_progress(suite.command(["tools"]), CAPABILITIES_TIMEOUT, &mut |_| {
            told += 1;
            std::thread::sleep(Duration::from_millis(100));
        })
        .unwrap();
        let took = started.elapsed();
        assert!(took < PIPE_GRACE + Duration::from_secs(5), "took {took:?}");
        assert!((1..200).contains(&told), "told {told}");
        assert_eq!(out.stdout.trim_ascii(), br#"{"a":1}"#);
        assert_eq!(String::from_utf8_lossy(&out.stderr).lines().count(), 200);
    }

    #[test]
    fn a_current_binary_is_ok() {
        let check = judge_capabilities(&path(), Some(0), RECORDED_CAPABILITIES.as_bytes());
        assert_eq!(
            check,
            BinaryCheck {
                ok: true,
                version: Some("0.3.0".into()),
                protocol: Some(1),
                tools: false,
                message: None
            }
        );
    }

    #[test]
    fn too_old_protocol_says_rebuild() {
        let copy =
            "TriageSuite at C:/tools/TriageSuite.exe is too old for this OxideLens; rebuild it";
        assert_eq!(too_old(&path()), copy);
        let zero = RECORDED_CAPABILITIES.replace(r#""protocol":1"#, r#""protocol":0"#);
        let check = judge_capabilities(&path(), Some(0), zero.as_bytes());
        assert_eq!(
            check,
            BinaryCheck {
                ok: false,
                version: Some("0.3.0".into()),
                protocol: Some(0),
                tools: false,
                message: Some(copy.into())
            }
        );
        // A protocol 1 build without a flag or command the app runs it with
        // is too old as well.
        for gone in [
            r#","cancel-on-stdin-eof""#,
            r#""progress-json","#,
            r#","config check""#,
        ] {
            let caps = RECORDED_CAPABILITIES.replacen(gone, "", 1);
            assert_ne!(caps, RECORDED_CAPABILITIES, "{gone}");
            let check = judge_capabilities(&path(), Some(0), caps.as_bytes());
            assert!(!check.ok, "{gone}");
            assert_eq!(check.message.as_deref(), Some(copy), "{gone}");
        }
        // A build without `capabilities` at all exits 2, clap's usage error.
        let check = judge_capabilities(&path(), Some(2), b"");
        assert_eq!(
            (check.ok, check.version, check.protocol, check.message),
            (false, None, None, Some(copy.to_string()))
        );
    }

    #[test]
    fn a_binary_that_is_not_the_suite_is_named_plainly() {
        for (code, stdout) in [
            (Some(0), &b"hello"[..]),
            (Some(0), &br#"{"protocol":-1}"#[..]),
            (Some(0), &b"{}"[..]),
            (Some(1), RECORDED_CAPABILITIES.as_bytes()),
            (None, &b""[..]),
        ] {
            let check = judge_capabilities(&path(), code, stdout);
            assert!(!check.ok, "{code:?}");
            let message = check.message.unwrap();
            assert!(
                message.starts_with("TriageSuite at C:/tools/TriageSuite.exe "),
                "{message}"
            );
            assert!(!message.contains("too old"), "{message}");
        }
    }

    #[test]
    fn config_check_args_keep_the_path_one_argument() {
        let config = Path::new("-x dir/ünï cöde.toml");
        let only = vec!["evtx".to_string(), "registry".to_string()];
        let args = config_check_args(Some(config), Some("-quick"), &only, &[]);
        let want: Vec<OsString> = [
            "config",
            "check",
            "--json",
            "--profile=-quick",
            "--only=evtx,registry",
            "--",
            "-x dir/ünï cöde.toml",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        assert_eq!(args, want);
        let bare = config_check_args(Some(config), None, &[], &["hayabusa".to_string()]);
        assert_eq!(bare[3], OsString::from("--skip=hayabusa"));
        assert_eq!(bare.len(), 6);
    }

    #[test]
    fn config_report_mirrors_the_suite_and_ignores_the_unknown() {
        let report = decode_config_report(RECORDED_REPORT.as_bytes()).unwrap();
        assert_eq!(report.config.as_deref(), Some("t.toml"));
        assert_eq!(report.profiles, ["quick"]);
        let codes: Vec<(ConfigSeverity, &str)> = report
            .findings
            .iter()
            .map(|f| (f.severity, f.code.as_str()))
            .collect();
        assert_eq!(
            codes,
            [
                (ConfigSeverity::Error, "bin_not_found"),
                (ConfigSeverity::Error, "threads_zero"),
                (ConfigSeverity::Warning, "bin_not_found"),
            ]
        );
        assert_eq!(report.tools[1].tool, "takajo");
        assert!(report.tools[1].enabled);

        // A code, a severity and fields this build does not know.
        let newer = r#"{"config":"t.toml","exit":2,"findings":[{"severity":"fatal","code":"unknown_tool_key","tool":null,"key":null,"message":"unknown key","hint":"x"}]}"#;
        let report = decode_config_report(newer.as_bytes()).unwrap();
        assert_eq!(report.findings[0].code, "unknown_tool_key");
        assert_eq!(report.findings[0].severity, ConfigSeverity::Unknown);
        assert!(report.tools.is_empty() && report.profile.is_none());
        // Not a report at all.
        for bad in [
            &b""[..],
            &b"42"[..],
            &b"[]"[..],
            &b"not json"[..],
            &br#"{"findings":7}"#[..],
        ] {
            assert_eq!(decode_config_report(bad), None);
        }
    }

    #[test]
    fn config_report_decoder_is_total() {
        let bytes = RECORDED_REPORT.as_bytes();
        let offsets: Vec<usize> = (0..=bytes.len()).collect();
        assert_total("config report prefix", &offsets, |n| {
            decode_config_report(&bytes[..n])
        });
        assert!((0..bytes.len()).all(|n| decode_config_report(&bytes[..n]).is_none()));
        let caps = RECORDED_CAPABILITIES.as_bytes();
        let offsets: Vec<usize> = (0..=caps.len()).collect();
        assert_total("capabilities prefix", &offsets, |n| {
            judge_capabilities(&path(), Some(0), &caps[..n])
        });
    }

    #[test]
    fn validate_report_decodes_and_is_total() {
        let report = decode_validate_report(VALIDATE.as_bytes()).unwrap();
        assert_eq!(
            report.captures[1],
            CaptureCheck {
                path: "cases/Collection-WS01".into(),
                host: Some("WS01".into()),
                valid: true,
                reason: None
            }
        );
        assert!(!report.captures[0].valid);
        // A verdict without `valid` is not valid.
        let report = decode_validate_report(br#"{"captures":[{"path":"x"}]}"#).unwrap();
        assert!(!report.captures[0].valid);
        let bytes = VALIDATE.as_bytes();
        let offsets: Vec<usize> = (0..=bytes.len()).collect();
        assert_total("validate report prefix", &offsets, |n| {
            decode_validate_report(&bytes[..n])
        });
        assert!((0..bytes.len()).all(|n| decode_validate_report(&bytes[..n]).is_none()));
    }
}
