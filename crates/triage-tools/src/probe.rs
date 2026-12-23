//! Whether a tool's binary starts, and the version it says it is.

use std::io::{ErrorKind, Read};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::ToolsError;

const POLL: Duration = Duration::from_millis(20);

/// The first non-empty line `bin --version` prints.
///
/// Hayabusa has no `--version`; it names its version on the first line of
/// `help`. That is asked when `--version` fails or prints nothing, and its
/// line only counts if there is a version number in it.
///
/// `timeout` is for each of the two. The binary runs in its own folder, as a
/// run invokes it, with stdin closed and never through a shell.
pub fn probe_version(bin: &Path, timeout: Duration) -> Result<String, ToolsError> {
    let refused = match ask(bin, "--version", timeout)? {
        Answer::Line(line) => return Ok(line),
        Answer::Nothing(why) => why,
    };
    match ask(bin, "help", timeout)? {
        Answer::Line(line) if holds_version(&line) => Ok(line),
        _ => Err(failed(bin, &format!("--version {refused}"))),
    }
}

enum Answer {
    Line(String),
    /// It ran, but there is no answer, for this reason.
    Nothing(String),
}

fn ask(bin: &Path, arg: &str, timeout: Duration) -> Result<Answer, ToolsError> {
    let ran = run(bin, arg, timeout)?;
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
/// or does not finish in time.
pub(crate) fn run(bin: &Path, arg: &str, timeout: Duration) -> Result<Ran, ToolsError> {
    let deadline = Instant::now() + timeout;
    let mut child =
        start(bin, arg, deadline).map_err(|e| failed(bin, &format!("does not start: {e}")))?;
    let stdout = child.stdout.take().map(collect);
    let stderr = child.stderr.take().map(collect);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL),
            waited => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(failed(
                    bin,
                    &match waited {
                        Err(e) => format!("cannot be waited for: {e}"),
                        Ok(_) => format!("did not answer {arg} within {timeout:?}"),
                    },
                ));
            }
        }
    };
    // The child has exited; a grandchild still holding a pipe open must not
    // hold this up past the deadline.
    let text = |output: Option<mpsc::Receiver<Vec<u8>>>| {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let bytes = output
            .and_then(|rx| {
                rx.recv_timeout(remaining.max(Duration::from_millis(100)))
                    .ok()
            })
            .unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned()
    };
    Ok(Ran {
        status,
        stdout: text(stdout),
        stderr: text(stderr),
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

fn start(bin: &Path, arg: &str, deadline: Instant) -> std::io::Result<Child> {
    let mut command = Command::new(bin);
    command
        .arg(arg)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(dir) = bin.parent() {
        command.current_dir(dir);
    }
    loop {
        match command.spawn() {
            // On Linux, a process forked while the binary was being written
            // holds it open until its own exec, a moment later.
            Err(e) if e.kind() == ErrorKind::ExecutableFileBusy && Instant::now() < deadline => {
                std::thread::sleep(POLL);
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

    fn fake(dir: &Path, name: &str) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let bin = dir.join(name);
        std::fs::copy(fake_tool_path(), &bin).unwrap();
        bin
    }

    fn failure(bin: &Path, timeout: Duration) -> String {
        match probe_version(bin, timeout) {
            Err(ToolsError::ProbeFailed(message)) => message,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn each_tool_is_asked_the_way_it_answers() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("Ana María");
        let takajo = fake(&dir, "takajo-2.17.0-win-x64.exe");
        assert_eq!(probe_version(&takajo, TIMEOUT).unwrap(), "2.17.0");
        let hayabusa = fake(&dir, "hayabusa-4.5.2-win-x64.exe");
        assert_eq!(
            probe_version(&hayabusa, TIMEOUT).unwrap(),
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
}
