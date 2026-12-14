//! Clean cancellation of a run.
//!
//! A run is cancelled by Ctrl-C or Ctrl-Break on its console, by SIGTERM (or
//! SIGHUP) on unix, or, with `run --cancel-on-stdin-eof`, by its stdin
//! reaching end of file, which is how a front end (OxideLens) asks for it:
//! it closes the child's stdin, then force-kills it after a grace period.
//!
//! Cancelling sets a [`CancelToken`]. Nothing is interrupted by the signal
//! itself; the run checks the token at its seams. No new archive, host,
//! in-process tool or external tool starts once it is set, and an external
//! tool that is running is killed (`external::invoke`). An in-process parser
//! that is already running finishes. The run then writes its manifest with
//! `final_exit_status` 7, skips the DuckDB views and exits 7
//! (`RunExit::Cancelled`).
//!
//! A second Ctrl-C or SIGTERM while the run is winding down exits 7 at once,
//! without a manifest, for the case where a long parser is what it is
//! waiting on.

use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use triage_core::error::RunExit;

/// The reason a tool that never started because the run was cancelled
/// carries: in its manifest entry (an in-process tool's `reason_samples`, an
/// external tool's `error`) and in its `tool_finished` message.
pub const NOT_STARTED: &str = "not started: the run was cancelled";

/// The `error` of an external tool that was running when the run was
/// cancelled, and was killed or died of the same signal.
pub const KILLED: &str = "cancelled: the run was cancelled and the process killed";

/// Shared "this run has been cancelled" flag. Clones share the one flag.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark the run cancelled. Idempotent.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// Cancel `token` on Ctrl-C, Ctrl-Break, SIGTERM or SIGHUP, and, when
/// `stdin_eof` is set, when stdin reaches end of file or can no longer be
/// read. Call once per process.
///
/// The stdin watcher reads and discards whatever arrives: the stream is a
/// signal, not a channel, so a front end only ever closes it. A failed
/// handler install is reported and the run goes on, as it would have before
/// this handler existed.
pub fn install(token: &CancelToken, stdin_eof: bool) {
    let handler = token.clone();
    if let Err(error) = ctrlc::set_handler(move || {
        if handler.is_cancelled() {
            eprintln!("Cancelled again: exiting now, without a manifest");
            std::process::exit(RunExit::Cancelled.code());
        }
        eprintln!(
            "Cancelling: no new tool or host will start and running external tools \
             are stopped; parsers already running finish first (cancel again to exit now)"
        );
        handler.cancel();
    }) {
        eprintln!("warning: cannot install the termination handler: {error}");
    }
    if stdin_eof {
        let watcher = token.clone();
        std::thread::spawn(move || {
            wait_for_eof(std::io::stdin().lock());
            watcher.cancel();
        });
    }
}

/// Read `input` until end of file or an error other than an interrupted
/// read, discarding what arrives.
fn wait_for_eof(mut input: impl Read) {
    let mut sink = [0u8; 4096];
    loop {
        match input.read(&mut sink) {
            Ok(0) => return,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_starts_clear_and_clones_share_the_flag() {
        let token = CancelToken::new();
        let clone = token.clone();
        assert!(!token.is_cancelled());
        clone.cancel();
        assert!(token.is_cancelled());
        clone.cancel();
        assert!(token.is_cancelled(), "cancel is idempotent");
    }

    #[test]
    fn eof_ends_the_wait_after_discarding_input() {
        wait_for_eof(&b"anything the front end wrote\n"[..]);
    }

    #[test]
    fn a_read_error_ends_the_wait() {
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        wait_for_eof(Broken);
    }
}
