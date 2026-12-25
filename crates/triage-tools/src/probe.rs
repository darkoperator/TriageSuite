//! Whether a tool's binary starts, and the version it says it is.

use std::io::{ErrorKind, Read};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::ToolsError;

const POLL: Duration = Duration::from_millis(20);

/// How a Windows program ends that lacks a DLL. Exit codes elsewhere are
/// never negative.
const STATUS_DLL_NOT_FOUND: i32 = 0xc000_0135_u32.cast_signed();
const VC_REDIST: &str = "https://aka.ms/vs/17/release/vc_redist.x64.exe";

/// The first non-empty line `bin --version` prints.
///
/// Hayabusa has no `--version`; it names its version on the first line of
/// `help`. That is asked when `--version` fails or prints nothing, and its
/// line only counts if there is a version number in it.
///
/// `timeout` is for each of the two. The binary runs in its own folder, as a
/// run invokes it, with stdin closed and never through a shell. Once
/// `cancelled` says so, nothing more is asked and a binary that is running is
/// killed.
pub fn probe_version(
    bin: &Path,
    timeout: Duration,
    cancelled: &dyn Fn() -> bool,
) -> Result<String, ToolsError> {
    let refused = match ask(bin, "--version", timeout, cancelled)? {
        Answer::Line(line) => return Ok(line),
        Answer::MissingRuntime => {
            return Err(failed(
                bin,
                &format!(
                    "does not start (0xc0000135): the Microsoft Visual C++ runtime is missing. \
                     Install it from {VC_REDIST} and try again"
                ),
            ))
        }
        Answer::Nothing(why) => why,
    };
    match ask(bin, "help", timeout, cancelled)? {
        Answer::Line(line) if holds_version(&line) => Ok(line),
        _ => Err(failed(bin, &format!("--version {refused}"))),
    }
}

enum Answer {
    Line(String),
    /// It ran, but there is no answer, for this reason.
    Nothing(String),
    /// Windows did not find a DLL it needs. Of those that Hayabusa and Takajo
    /// do not bring along, only the Visual C++ runtime is not part of Windows.
    MissingRuntime,
}

fn ask(
    bin: &Path,
    arg: &str,
    timeout: Duration,
    cancelled: &dyn Fn() -> bool,
) -> Result<Answer, ToolsError> {
    let ran = run(bin, arg, timeout, cancelled)?;
    if ran.status.code() == Some(STATUS_DLL_NOT_FOUND) {
        return Ok(Answer::MissingRuntime);
    }
    if !ran.status.success() {
        return Ok(Answer::Nothing(format!("failed ({})", ran.status)));
    }
    Ok(ran
        .stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map_or_else(
            || Answer::Nothing("printed nothing".to_string()),
            |line| Answer::Line(line.to_string()),
        ))
}

/// What a tool printed, and how it ended.
pub(crate) struct Ran {
    pub status: ExitStatus,
    pub stdout: String,
    pub stderr: String,
}

/// Runs `bin arg` in the binary's own folder. An error when it does not start
/// or does not finish in time, or when it is `cancelled`, which also keeps it
/// from starting.
pub(crate) fn run(
    bin: &Path,
    arg: &str,
    timeout: Duration,
    cancelled: &dyn Fn() -> bool,
) -> Result<Ran, ToolsError> {
    if cancelled() {
        return Err(failed(bin, &format!("was not asked for {arg}: cancelled")));
    }
    let deadline = Instant::now() + timeout;
    let stopped = || {
        failed(
            bin,
            &format!("was stopped before it answered {arg}: cancelled"),
        )
    };
    let mut child = start(bin, arg, deadline, cancelled).map_err(|e| match e.kind() {
        ErrorKind::ExecutableFileBusy if cancelled() => stopped(),
        _ => failed(bin, &format!("does not start: {e}")),
    })?;
    let stdout = child.stdout.take().map(collect);
    let stderr = child.stderr.take().map(collect);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline && !cancelled() => std::thread::sleep(POLL),
            waited => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(match waited {
                    Err(e) => failed(bin, &format!("cannot be waited for: {e}")),
                    Ok(_) if cancelled() => stopped(),
                    Ok(_) => failed(bin, &format!("did not answer {arg} within {timeout:?}")),
                });
            }
        }
    };
    // The child has exited; a grandchild still holding a pipe open must not
    // hold this up past the deadline, or a cancel.
    let text = |output: Option<mpsc::Receiver<Vec<u8>>>| {
        let until = deadline.max(Instant::now() + Duration::from_millis(100));
        let bytes = loop {
            match output.as_ref().map(|rx| rx.recv_timeout(POLL)) {
                Some(Ok(bytes)) => break bytes,
                Some(Err(mpsc::RecvTimeoutError::Timeout)) if cancelled() => return Err(stopped()),
                Some(Err(mpsc::RecvTimeoutError::Timeout)) if Instant::now() < until => {}
                _ => break Vec::new(),
            }
        };
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    };
    Ok(Ran {
        status,
        stdout: text(stdout)?,
        stderr: text(stderr)?,
    })
}

/// Reads all of `pipe` on another thread, so that it never fills up.
fn collect(mut pipe: impl Read + Send + 'static) -> mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        // A read error leaves whatever arrived; the exit status decides.
        let _ = pipe.read_to_end(&mut bytes);
        let _ = tx.send(bytes);
    });
    rx
}

fn start(
    bin: &Path,
    arg: &str,
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
) -> std::io::Result<Child> {
    let mut command = Command::new(bin);
    command
        .arg(arg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = bin.parent() {
        command.current_dir(dir);
    }
    retry_while_busy(deadline, cancelled, || command.spawn())
}

/// What `spawn` returns, once that is not that the binary is busy. It is not
/// tried again after the deadline or a cancel.
fn retry_while_busy<T>(
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
    mut spawn: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    loop {
        match spawn() {
            // On Linux, a process forked while the binary was being written
            // holds it open until its own exec, a moment later.
            Err(e) if e.kind() == ErrorKind::ExecutableFileBusy && Instant::now() < deadline => {
                std::thread::sleep(POLL);
                if cancelled() {
                    return Err(e);
                }
            }
            started => return started,
        }
    }
}

/// Whether `line` holds something like `4.5`.
fn holds_version(line: &str) -> bool {
    line.as_bytes()
        .windows(3)
        .any(|w| w[0].is_ascii_digit() && w[1] == b'.' && w[2].is_ascii_digit())
}

fn failed(bin: &Path, what: &str) -> ToolsError {
    ToolsError::ProbeFailed(format!("{} {what}", bin.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use triage_testkit::fake_github::fake_tool_path;

    const TIMEOUT: Duration = Duration::from_secs(60);

    fn never() -> bool {
        false
    }

    fn fake(dir: &Path, name: &str) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let bin = dir.join(name);
        std::fs::copy(fake_tool_path(), &bin).unwrap();
        bin
    }

    fn failure(bin: &Path, timeout: Duration) -> String {
        match probe_version(bin, timeout, &never) {
            Err(ToolsError::ProbeFailed(message)) => message,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn each_tool_is_asked_the_way_it_answers() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("Ana María");
        let takajo = fake(&dir, "takajo-2.17.0-win-x64.exe");
        assert_eq!(probe_version(&takajo, TIMEOUT, &never).unwrap(), "2.17.0");
        let hayabusa = fake(&dir, "hayabusa-4.5.2-win-x64.exe");
        assert_eq!(
            probe_version(&hayabusa, TIMEOUT, &never).unwrap(),
            "Hayabusa v4.5.2 - Test Release"
        );
    }

    #[test]
    fn a_help_text_without_a_version_is_no_answer() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake(tmp.path(), "hayabusa-next-win-x64.exe");
        let message = failure(&bin, TIMEOUT);
        assert!(message.contains("--version failed"), "{message}");
    }

    #[test]
    fn a_binary_that_fails_or_does_not_start_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        let failing = fake(tmp.path(), "other-1.0-win-x64.exe");
        let message = failure(&failing, TIMEOUT);
        assert!(message.contains("--version failed"), "{message}");

        let message = failure(&tmp.path().join("absent.exe"), TIMEOUT);
        assert!(message.contains("does not start"), "{message}");
    }

    /// STATUS_DLL_NOT_FOUND. Takajo's `duckdb.dll` needs the runtime, which a
    /// new Windows does not have.
    #[cfg(windows)]
    #[test]
    fn a_binary_without_the_visual_cpp_runtime_says_where_to_get_it() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake(tmp.path(), "takajo-2.17.0-win-x64.exe");
        let log = tmp.path().join("calls.log");
        std::fs::write(&log, "").unwrap();
        std::fs::write(tmp.path().join("exit-code"), 0xc000_0135_u32.to_string()).unwrap();
        assert_eq!(
            failure(&bin, TIMEOUT),
            format!(
                "{} does not start (0xc0000135): the Microsoft Visual C++ runtime is missing. \
                 Install it from https://aka.ms/vs/17/release/vc_redist.x64.exe and try again",
                bin.display()
            )
        );
        let calls = std::fs::read_to_string(&log).unwrap();
        assert_eq!(calls.trim(), "--version", "`help` would fail the same way");
    }

    #[test]
    fn a_binary_that_hangs_is_stopped() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake(tmp.path(), "takajo-2.17.0-win-x64.exe");
        std::fs::write(tmp.path().join("hang"), "").unwrap();
        let started = Instant::now();
        let message = failure(&bin, Duration::from_millis(300));
        assert!(message.contains("did not answer"), "{message}");
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    #[test]
    fn a_cancel_stops_a_binary_that_hangs() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake(tmp.path(), "takajo-2.17.0-win-x64.exe");
        std::fs::write(tmp.path().join("hang"), "").unwrap();
        let started = Instant::now();
        let cancelled = || started.elapsed() > Duration::from_millis(300);
        let result = probe_version(&bin, Duration::from_secs(20), &cancelled);
        assert!(started.elapsed() < Duration::from_secs(10));
        let message = result.unwrap_err().to_string();
        assert!(message.contains("cancelled"), "{message}");
    }

    #[test]
    fn after_a_cancel_help_is_not_asked() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake(tmp.path(), "hayabusa-4.5.2-win-x64.exe");
        let log = tmp.path().join("calls.log");
        std::fs::write(&log, "").unwrap();
        let calls = || std::fs::read_to_string(&log).unwrap();
        // Cancelled while `--version` runs, or just after.
        let cancelled = || !calls().is_empty();
        let message = probe_version(&bin, TIMEOUT, &cancelled)
            .unwrap_err()
            .to_string();
        assert!(message.contains("cancelled"), "{message}");
        assert_eq!(calls().trim(), "--version");
    }

    /// The tool has exited, but a process it started keeps its pipes open.
    #[test]
    fn a_cancel_ends_the_wait_for_output() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake(tmp.path(), "takajo-2.17.0-win-x64.exe");
        let hold_pipes = tmp.path().join("hold-pipes");
        std::fs::write(&hold_pipes, "").unwrap();
        let started = Instant::now();
        let cancelled = || started.elapsed() > Duration::from_secs(1);
        let result = probe_version(&bin, Duration::from_secs(20), &cancelled);
        let took = started.elapsed();
        std::fs::remove_file(hold_pipes).unwrap();
        assert!(took < Duration::from_secs(10), "took {took:?}");
        let message = result.unwrap_err().to_string();
        assert!(message.contains("cancelled"), "{message}");
    }

    #[test]
    fn a_cancel_ends_the_wait_for_a_busy_binary() {
        let attempts = std::cell::Cell::new(0);
        let deadline = Instant::now() + Duration::from_secs(5);
        let result = retry_while_busy(deadline, &|| attempts.get() == 3, || {
            attempts.set(attempts.get() + 1);
            Err::<(), _>(ErrorKind::ExecutableFileBusy.into())
        });
        assert_eq!(result.unwrap_err().kind(), ErrorKind::ExecutableFileBusy);
        assert_eq!(attempts.get(), 3, "it must not be started after a cancel");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_cancel_while_the_binary_is_busy_says_so() {
        let tmp = tempfile::tempdir().unwrap();
        let bin = fake(tmp.path(), "takajo-2.17.0-lin-x64-gnu");
        let _writer = std::fs::File::options().append(true).open(&bin).unwrap();
        let started = Instant::now();
        let cancelled = || started.elapsed() > Duration::from_millis(300);
        let result = probe_version(&bin, Duration::from_secs(20), &cancelled);
        assert!(started.elapsed() < Duration::from_secs(10));
        let message = result.unwrap_err().to_string();
        assert!(message.contains("cancelled"), "{message}");
    }
}
