use super::config::ResolvedConfig;
use super::registry;
use super::report::ExternalToolReport;
use super::tool::ExternalTool;
use crate::cancel::CancelToken;
use std::ffi::OsString;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How long a tool gets to answer each question about its version.
pub(crate) const VERSION_TIMEOUT: Duration = Duration::from_secs(10);

/// Where a tool's binary was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BinSource {
    /// The config names it.
    Config,
    /// It is installed in the tools folder (`triage_tools`).
    Managed,
    Path,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBin {
    /// Absolute: a tool runs in its own directory, where a relative path
    /// would mean something else.
    pub path: PathBuf,
    pub source: BinSource,
}

/// Find the binary of the tool `key`. A `configured` value other than
/// `default` is the user's choice, and nothing else is tried when it is not
/// there. Otherwise the managed install is used, or else the first `default`
/// on `PATH`. `None` means the tool is not available.
pub fn resolve_tool_bin(key: &str, configured: &str, default: &str) -> Option<ResolvedBin> {
    let (path, source) = if configured != default {
        (resolve_bin(configured)?, BinSource::Config)
    } else if let Some(path) = managed_bin(key) {
        (path, BinSource::Managed)
    } else {
        (resolve_bin(default)?, BinSource::Path)
    };
    Some(ResolvedBin {
        path: std::path::absolute(&path).unwrap_or(path),
        source,
    })
}

/// `resolve_tool_bin` for `tool` as `cfg` configures it. A run and `config
/// check` both use this, so they cannot disagree.
pub(crate) fn find_bin(tool: &dyn ExternalTool, cfg: &ResolvedConfig) -> Option<ResolvedBin> {
    let defaults = ResolvedConfig::default();
    resolve_tool_bin(tool.key(), tool.bin(cfg), tool.bin(&defaults))
}

/// Why a run with `cfg` cannot see what is installed, if the record of it
/// cannot be read and an enabled tool is looked for there. The message names
/// the file.
pub fn unreadable_record(cfg: &ResolvedConfig) -> Option<String> {
    let defaults = ResolvedConfig::default();
    let matters = registry::ALL
        .iter()
        .any(|tool| tool.enabled(cfg) && tool.bin(cfg) == tool.bin(&defaults));
    if !matters {
        return None;
    }
    let folder = triage_tools::Folder::open(triage_tools::tools_dir().ok()?).ok()?;
    let error = folder.installed().err()?;
    Some(format!(
        "the installed Hayabusa and Takajo are not used: {error}"
    ))
}

/// The installed binary of the tool `key`. A tools folder that cannot be read
/// counts as having nothing installed ([`unreadable_record`] says so).
fn managed_bin(key: &str) -> Option<PathBuf> {
    let folder = triage_tools::Folder::open(triage_tools::tools_dir().ok()?).ok()?;
    let installed = folder.installed().ok()?;
    let bin = folder.dir().join(&installed.tools.get(key)?.bin);
    bin.is_file().then_some(bin)
}

/// An explicit path (containing a separator) is checked directly; a bare name
/// is looked up on `PATH`, first match wins. On Windows the name may leave out
/// the extension, as at a prompt.
fn resolve_bin(configured: &str) -> Option<PathBuf> {
    let candidate = Path::new(configured);
    if candidate.components().count() > 1 {
        return candidate.is_file().then(|| candidate.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    find_in(std::env::split_paths(&path_var), &names_on_path(configured))
}

/// The first file in `dirs` with one of `names`, which are tried in order in
/// each folder.
pub(crate) fn find_in(dirs: impl Iterator<Item = PathBuf>, names: &[String]) -> Option<PathBuf> {
    dirs.flat_map(|dir| names.iter().map(move |name| dir.join(name)))
        .find(|p| p.is_file())
}

#[cfg(not(windows))]
fn names_on_path(name: &str) -> Vec<String> {
    vec![name.to_string()]
}

#[cfg(windows)]
fn names_on_path(name: &str) -> Vec<String> {
    names_with_extensions(name, std::env::var("PATHEXT").ok().as_deref())
}

/// The file names that `name` can stand for, in the order they are tried in
/// each folder: with each extension in `pathext`, and as it is. The latter is
/// first only if it has an extension, since a file without one is rarely a
/// program on Windows (npm, for one, puts a shell script beside its `.cmd`).
#[cfg(windows)]
fn names_with_extensions(name: &str, pathext: Option<&str>) -> Vec<String> {
    let pathext = pathext
        .filter(|list| !list.trim().is_empty())
        .unwrap_or(".COM;.EXE;.BAT;.CMD");
    let mut names: Vec<String> = pathext
        .split(';')
        .map(str::trim)
        .filter(|extension| !extension.is_empty())
        .map(|extension| format!("{name}{}", extension.to_lowercase()))
        .collect();
    let as_is = match Path::new(name).extension() {
        Some(_) => 0,
        None => names.len(),
    };
    names.insert(as_is, name.to_string());
    names
}

/// The raw stdout/stderr an invocation produced, kept separate from
/// `ExternalToolReport` (which is serialized straight into the run manifest)
/// so a chatty tool's full output never inflates that file — this is only
/// for the process log. Empty for an invocation that never started (`invoke`'s
/// spawn-failure arm below): there is no process output to have captured.
#[derive(Debug, Default, Clone)]
pub(super) struct CapturedOutput {
    pub stdout: String,
    pub stderr: String,
}

/// What one `invoke` call came to: the manifest report, the process output
/// for the process log, and whether the run's cancellation killed the process.
#[derive(Debug)]
pub(super) struct Invoked {
    pub report: ExternalToolReport,
    pub captured: CapturedOutput,
    pub cancelled: bool,
}

/// The `error` of an external tool the run's cancellation killed.
pub(super) const CANCELLED_MESSAGE: &str = crate::cancel::KILLED;

/// How often a running tool is checked for having exited, and the run for
/// having been cancelled.
const POLL: Duration = Duration::from_millis(100);

/// How long a killed tool's two output pipes are given, together, to drain. A process the
/// tool started itself can still hold them open after the tool is gone, and
/// a cancelled run must not wait on it.
const DRAIN_AFTER_KILL: Duration = Duration::from_secs(2);

/// A pipe's reader thread and the buffer it fills.
type Reader = (JoinHandle<()>, Arc<Mutex<Vec<u8>>>);

/// Read `pipe` to its end on a thread of its own, into a buffer the caller
/// can take at any point, finished or not.
fn drain<R: Read + Send + 'static>(pipe: Option<R>) -> Reader {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&buffer);
    let handle = std::thread::spawn(move || {
        let Some(mut pipe) = pipe else { return };
        let mut chunk = [0u8; 8192];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => return,
                Ok(n) => sink
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return,
            }
        }
    });
    (handle, buffer)
}

/// What a reader collected, lossily decoded. Waits for the reader to finish,
/// until `deadline` when one is given.
fn collected((handle, buffer): Reader, deadline: Option<Instant>) -> String {
    match deadline {
        None => {
            let _ = handle.join();
        }
        Some(deadline) => {
            while !handle.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
    let bytes = buffer.lock().unwrap_or_else(|p| p.into_inner());
    String::from_utf8_lossy(&bytes).into_owned()
}

/// What a tool that is gone printed, with both pipes given `limit` between
/// them to drain: one deadline, so the pair never waits twice as long.
fn drain_after_kill(stdout: Reader, stderr: Reader, limit: Duration) -> CapturedOutput {
    let deadline = Some(Instant::now() + limit);
    CapturedOutput {
        stdout: collected(stdout, deadline),
        stderr: collected(stderr, deadline),
    }
}

/// Whether a tool that exited on its own was stopped by the cancel. A
/// console Ctrl-C reaches the tool as well as the run, so the tool can die
/// of it before the run reads the token: a failed exit once the run is
/// cancelled is the cancel's doing. A clean exit is the tool's own result.
fn exit_is_cancel(success: bool, cancel: &CancelToken) -> bool {
    !success && cancel.is_cancelled()
}

/// Run `bin` with `args` to completion and fold the outcome into a report.
///
/// `find_outputs` is called only when the process exits successfully, and decides what
/// counts as "this tool's output" — a single file/dir existence check for most tools, or
/// a directory glob for logon-summary (which writes a variable number of `<prefix>-*.csv`
/// files, none at all if it found nothing to summarize).
///
/// Also returns the process's raw stdout/stderr as `CapturedOutput`, so the
/// caller can write it into `process_logs/<tool>.log` — the process log's
/// value for an external tool is its real captured output, not a summary.
///
/// Both pipes are read on threads of their own while the exit is polled
/// every `POLL`, so the captured output is exactly what `Command::output`
/// collected. When `cancel` is set the process is killed and reaped, the
/// report says so (`CANCELLED_MESSAGE`) and claims no output, and the process
/// log gets whatever the tool printed before it was killed. A tool that
/// exits with a failure after the cancel (a console Ctrl-C reaches it too)
/// is reported the same way (`exit_is_cancel`). The child stays
/// in this process's own job object or process group: no new group is made,
/// so a front end that kills the run's group kills its tools too.
pub(super) fn invoke(
    bin: &Path,
    args: &[OsString],
    tool: &str,
    cancel: &CancelToken,
    find_outputs: impl FnOnce() -> Vec<PathBuf>,
) -> Invoked {
    let mut cmd = Command::new(bin);
    cmd.args(args);
    // No external tool is ever attached to a terminal here, and one that decides
    // to prompt would hang the run forever with nothing in the output to say why
    // (several forensic CLIs drop into an interactive menu when they think a
    // human is present). Closing stdin turns that class of hazard into an
    // immediate EOF — the same kind of general safe default as the cwd rule
    // below.
    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    // Takajo (2.16.1) checks that its own executable exists relative to the process's
    // cwd and refuses to run otherwise, regardless of the absolute paths passed via its
    // own flags — it must be invoked from its own install directory. Setting this for
    // every external tool (not just Takajo) is a safe, general default.
    if let Some(parent) = bin.parent() {
        cmd.current_dir(parent);
    }
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            return Invoked {
                report: ExternalToolReport {
                    tool: tool.to_string(),
                    found: true,
                    invoked: false,
                    exit_code: None,
                    output_paths: Vec::new(),
                    error: Some(e.to_string()),
                    ..Default::default()
                },
                captured: CapturedOutput::default(),
                cancelled: false,
            }
        }
    };
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    let waited = loop {
        match child.try_wait() {
            Ok(Some(status)) if exit_is_cancel(status.success(), cancel) => {
                break Err(status.code())
            }
            Ok(Some(status)) => break Ok(status),
            Ok(None) if cancel.is_cancelled() => {
                // `kill` fails only when the process has already exited,
                // and `wait` then reaps it either way.
                let _ = child.kill();
                break Err(child.wait().ok().and_then(|status| status.code()));
            }
            Ok(None) => std::thread::sleep(POLL),
            Err(e) => {
                // The exit could not be read. Kill rather than leave a
                // process the run can no longer account for.
                let _ = child.kill();
                let _ = child.wait();
                let captured = drain_after_kill(stdout, stderr, DRAIN_AFTER_KILL);
                return Invoked {
                    report: ExternalToolReport {
                        tool: tool.to_string(),
                        found: true,
                        invoked: true,
                        exit_code: None,
                        output_paths: Vec::new(),
                        error: Some(format!("cannot read the exit status: {e}")),
                        ..Default::default()
                    },
                    captured,
                    cancelled: false,
                };
            }
        }
    };
    let status = match waited {
        Ok(status) => status,
        Err(exit_code) => {
            let captured = drain_after_kill(stdout, stderr, DRAIN_AFTER_KILL);
            return Invoked {
                report: ExternalToolReport {
                    tool: tool.to_string(),
                    found: true,
                    invoked: true,
                    exit_code,
                    output_paths: Vec::new(),
                    error: Some(CANCELLED_MESSAGE.to_string()),
                    ..Default::default()
                },
                captured,
                cancelled: true,
            };
        }
    };
    let stdout = collected(stdout, None);
    let stderr_text = collected(stderr, None);
    let ok = status.success();
    // Only claim output paths in the manifest if they actually exist on disk —
    // a zero exit code alone doesn't guarantee the tool wrote anything. An
    // external tool's files are all this side can check: unlike the in-process
    // router, which reports the destinations it published
    // (`OutputRouter::finish`), a child process tells us nothing but its exit
    // code.
    let output_paths = if ok { find_outputs() } else { Vec::new() };
    let error = (!ok).then(|| {
        let trimmed = stderr_text.trim();
        if trimmed.is_empty() {
            format!("exited with status {:?}", status.code())
        } else {
            trimmed.to_string()
        }
    });
    Invoked {
        report: ExternalToolReport {
            tool: tool.to_string(),
            found: true,
            invoked: true,
            exit_code: status.code(),
            output_paths,
            error,
            ..Default::default()
        },
        captured: CapturedOutput {
            stdout,
            stderr: stderr_text,
        },
        cancelled: false,
    }
}

/// A single-element output list if `path` exists, else empty. The common case for tools
/// that write exactly one known file/directory (everything but `logon-summary`).
pub(super) fn path_if_exists(path: &Path) -> Vec<PathBuf> {
    if path.exists() {
        vec![path.to_path_buf()]
    } else {
        Vec::new()
    }
}

/// Files directly under `dir` whose basename starts with `prefix`, sorted for
/// deterministic reporting. Used for `logon-summary`, which writes a variable number of
/// `<prefix>-*.csv` files (none at all if it found nothing to summarize).
pub(super) fn files_with_prefix(dir: &Path, prefix: &str) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut matches: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(prefix))
        })
        .collect();
    matches.sort();
    matches
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn resolves_an_explicit_path_to_an_existing_file() {
        let td = TempDir::new().unwrap();
        let bin = td.path().join("my-tool");
        fs::write(&bin, b"#!/bin/sh\n").unwrap();
        assert_eq!(resolve_bin(bin.to_str().unwrap()), Some(bin));
    }

    #[test]
    fn explicit_path_to_a_missing_file_resolves_to_none() {
        let td = TempDir::new().unwrap();
        let missing = td.path().join("nope");
        assert_eq!(resolve_bin(missing.to_str().unwrap()), None);
    }

    #[cfg(unix)]
    #[test]
    fn bare_name_resolves_via_path() {
        // `sh` is present on every unix CI/dev runner this suite targets.
        assert!(resolve_bin("sh").is_some());
    }

    #[test]
    fn unknown_bare_name_resolves_to_none() {
        assert_eq!(resolve_bin("definitely-not-a-real-binary-xyz123"), None);
    }

    #[cfg(windows)]
    #[test]
    fn a_bare_name_may_leave_out_a_pathext_extension() {
        assert_eq!(
            names_with_extensions("hayabusa", Some(".EXE; .Cmd;;")),
            ["hayabusa.exe", "hayabusa.cmd", "hayabusa"]
        );
        assert_eq!(
            names_with_extensions("hayabusa.exe", Some(".EXE")),
            ["hayabusa.exe", "hayabusa.exe.exe"]
        );
        let default = ["t.com", "t.exe", "t.bat", "t.cmd", "t"];
        assert_eq!(names_with_extensions("t", None), default);
        assert_eq!(names_with_extensions("t", Some("")), default);
    }

    /// A long-running native program that is one process for its whole
    /// life, so killing it ends it.
    fn long_running() -> (PathBuf, Vec<OsString>) {
        #[cfg(windows)]
        {
            let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
            let ping = PathBuf::from(root).join(r"System32\PING.EXE");
            (
                ping,
                ["-n", "120", "127.0.0.1"].map(OsString::from).to_vec(),
            )
        }
        #[cfg(not(windows))]
        {
            (resolve_bin("sleep").unwrap(), vec![OsString::from("120")])
        }
    }

    /// A cancel while a tool runs kills it and returns at once, reporting the
    /// process as started and cancelled, and claims none of its output.
    #[test]
    fn a_cancel_kills_the_running_process() {
        let (bin, args) = long_running();
        let cancel = CancelToken::new();
        let canceller = cancel.clone();
        let started = std::time::Instant::now();
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(500));
            canceller.cancel();
        });

        let outcome = invoke(&bin, &args, "hayabusa-csv", &cancel, || {
            panic!("a cancelled tool's outputs are never looked for")
        });
        trigger.join().unwrap();

        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "took {:?}",
            started.elapsed()
        );
        assert!(outcome.cancelled);
        assert!(outcome.report.found && outcome.report.invoked);
        assert!(outcome.report.output_paths.is_empty());
        assert_eq!(outcome.report.error.as_deref(), Some(CANCELLED_MESSAGE));
    }

    /// A console Ctrl-C reaches the tool as well as the run, so the tool can
    /// die of it before the run reads the token. A failed exit seen after
    /// the cancel is the cancel's doing; a clean exit, or a failure with no
    /// cancel, is what the tool reported.
    #[test]
    fn a_failed_exit_after_a_cancel_reads_as_cancelled() {
        let cancel = CancelToken::new();
        assert!(
            !exit_is_cancel(false, &cancel),
            "no cancel: a failure is a failure"
        );
        assert!(!exit_is_cancel(true, &cancel));
        cancel.cancel();
        assert!(exit_is_cancel(false, &cancel));
        assert!(
            !exit_is_cancel(true, &cancel),
            "finished cleanly before the cancel"
        );
    }

    /// The pipes of a killed tool share one drain deadline, not one each.
    #[test]
    fn both_pipes_share_one_drain_deadline() {
        // Readers that never finish: the write ends stay open for the
        // whole test.
        let (out_r, out_w) = std::io::pipe().unwrap();
        let (err_r, err_w) = std::io::pipe().unwrap();
        let started = std::time::Instant::now();
        let captured = drain_after_kill(
            drain(Some(out_r)),
            drain(Some(err_r)),
            std::time::Duration::from_millis(600),
        );
        let took = started.elapsed();
        drop((out_w, err_w));
        assert!(captured.stdout.is_empty() && captured.stderr.is_empty());
        assert!(
            took < std::time::Duration::from_millis(1100),
            "two pipes must not take two deadlines: {took:?}"
        );
    }

    /// A token cancelled before the call still lets the process start (the
    /// caller checks the token before starting a tool), and kills it at the
    /// first poll.
    #[test]
    fn an_already_cancelled_token_kills_at_the_first_poll() {
        let (bin, args) = long_running();
        let cancel = CancelToken::new();
        cancel.cancel();
        let started = std::time::Instant::now();
        let outcome = invoke(&bin, &args, "hayabusa-csv", &cancel, Vec::new);
        assert!(outcome.cancelled);
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    /// Reading both pipes while polling the exit must capture exactly what
    /// `Command::output` did, including more than a pipe buffer holds on
    /// each stream (a child blocked on a full pipe would never exit).
    #[cfg(unix)]
    #[test]
    fn captures_large_stdout_and_stderr_exactly() {
        let td = TempDir::new().unwrap();
        let bin = td.path().join("chatty");
        triage_testkit::synthetic::write_executable(
            &bin,
            "#!/bin/sh\nhead -c 300000 /dev/zero | tr '\\0' a\nprintf 'line\\n'\nhead -c 300000 /dev/zero | tr '\\0' b >&2\nexit 3\n",
        );
        let outcome = invoke(&bin, &[], "chatty", &CancelToken::new(), Vec::new);
        assert!(!outcome.cancelled);
        assert_eq!(outcome.report.exit_code, Some(3));
        assert_eq!(
            outcome.captured.stdout,
            format!("{}line\n", "a".repeat(300_000))
        );
        assert_eq!(outcome.captured.stderr, "b".repeat(300_000));
        assert_eq!(
            outcome.report.error.as_deref(),
            Some(outcome.captured.stderr.as_str())
        );
    }

    /// The same on Windows, through a native program: what PING.EXE prints
    /// for one echo to the loopback address arrives in full on stdout.
    #[cfg(windows)]
    #[test]
    fn captures_a_native_programs_stdout() {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let ping = PathBuf::from(root).join(r"System32\PING.EXE");
        let args = ["-n", "1", "127.0.0.1"].map(OsString::from);
        let outcome = invoke(&ping, &args, "ping", &CancelToken::new(), Vec::new);
        assert!(!outcome.cancelled);
        assert_eq!(outcome.report.exit_code, Some(0), "{:?}", outcome.report);
        assert!(outcome.captured.stdout.contains("127.0.0.1"));
        assert!(outcome.captured.stdout.ends_with('\n'), "read to the end");
    }
}
