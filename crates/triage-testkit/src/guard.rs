//! Running a test that could overflow its stack, hang or exhaust memory: in
//! a child process of the test binary, watched by its parent.

use std::process::Command;
use std::time::{Duration, Instant};

const VARIABLE: &str = "TRIAGE_GUARDED_TEST";
const TIME_LIMIT: Duration = Duration::from_secs(60);
/// Resident memory, in KiB, at which the child is killed.
const MEMORY_LIMIT: u64 = 1536 * 1024;

/// True in the child, which then runs the test's body. In the parent, runs
/// test `name` in a child, fails if it crashed or passed a limit, and returns
/// false. `name` is the test's full name in its binary. The memory limit is
/// watched with `ps`, so not on Windows.
pub fn in_child(name: &str) -> bool {
    if std::env::var(VARIABLE).is_ok_and(|v| v == name) {
        return true;
    }
    let binary = std::env::current_exe().expect("the test binary");
    let mut child = Command::new(binary)
        .args([name, "--exact", "--nocapture"])
        .env(VARIABLE, name)
        .spawn()
        .expect("spawn the test binary");
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("wait for the child") {
            assert!(status.success(), "{name}: the child died: {status}");
            return false;
        }
        let resident = resident_kib(child.id());
        let slow = start.elapsed() > TIME_LIMIT;
        if slow || resident > MEMORY_LIMIT {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "{name}: killed after {:?} holding {resident} KiB",
                start.elapsed()
            );
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn resident_kib(pid: u32) -> u64 {
    Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .ok()
        .and_then(|out| String::from_utf8_lossy(&out.stdout).trim().parse().ok())
        .unwrap_or(0)
}
