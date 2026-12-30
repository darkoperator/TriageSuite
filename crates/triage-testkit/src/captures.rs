//! Which real capture hosts a capture-gated sweep runs on.
//!
//! The evidence tree is `test captures/` at the workspace root (a link made
//! by `private/setup.sh`), or `TRIAGE_CAPTURES_DIR` when set. Each capture is
//! a Velociraptor collection directory named `Collection-<HOST>...`.
//!
//! `TRIAGE_CAPTURE_HOSTS` picks the hosts a sweep covers:
//!
//! - unset, empty or `quick`: the cheapest host the sweep covers that is
//!   present, so each suite still runs once (`HOSTS` is cheapest first);
//! - `all`: every host the sweep covers;
//! - otherwise a comma-separated list of host names and OS tags (`win10`,
//!   `win11`, `server`), e.g. `win11,STDC1`.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// The capture hosts, cheapest first (by capture size), with the OS tag
/// each answers to in `TRIAGE_CAPTURE_HOSTS`.
pub const HOSTS: &[(&str, &str)] = &[
    ("DESKTOP", "win11"),
    ("STDC1", "server"),
    ("STCL1", "win10"),
];

/// One capture present on disk.
#[derive(Debug, Clone)]
pub struct Capture {
    /// The sweep name it was found by (`DESKTOP`, `STDC1`, ...).
    pub host: String,
    /// The `Collection-...` directory.
    pub path: PathBuf,
}

/// The evidence tree: `TRIAGE_CAPTURES_DIR`, else the nearest `test captures`
/// directory at or above this crate's workspace. It may not exist.
pub fn root() -> PathBuf {
    if let Some(dir) = std::env::var_os("TRIAGE_CAPTURES_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    here.ancestors()
        .map(|a| a.join("test captures"))
        .find(|p| p.is_dir())
        .unwrap_or_else(|| here.join("../../test captures"))
}

/// The sweep name `needle` stands for: a host name, or a collection prefix
/// such as `Collection-STDC1`. `None` when it names no known host.
fn host_of(needle: &str) -> Option<&'static str> {
    let bare = needle.strip_prefix("Collection-").unwrap_or(needle);
    HOSTS
        .iter()
        .map(|(h, _)| *h)
        .find(|h| bare.eq_ignore_ascii_case(h) || bare.starts_with(h))
}

/// The capture for `host` (a sweep name or a collection prefix), if present.
pub fn find(host: &str) -> Option<Capture> {
    let name = host_of(host)?;
    let mut found: Vec<PathBuf> = std::fs::read_dir(root())
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(&format!("Collection-{name}")))
        })
        .collect();
    found.sort();
    found.into_iter().next().map(|path| Capture {
        host: name.to_string(),
        path,
    })
}

/// Every known capture present on this machine, cheapest first.
pub fn available() -> Vec<Capture> {
    HOSTS.iter().filter_map(|(h, _)| find(h)).collect()
}

/// Whether a sweep over `sweep` runs `needle` under `TRIAGE_CAPTURE_HOSTS`
/// (see the module comment). A needle that names no known host runs only
/// under `all` or by its own name.
pub fn in_sweep(needle: &str, sweep: &[&str]) -> bool {
    let selection = std::env::var("TRIAGE_CAPTURE_HOSTS").unwrap_or_default();
    selected(needle, sweep, &selection, |h| find(h).is_some())
}

fn selected(needle: &str, sweep: &[&str], selection: &str, present: impl Fn(&str) -> bool) -> bool {
    let selection = selection.trim();
    let host = host_of(needle);
    if selection.eq_ignore_ascii_case("all") {
        return true;
    }
    if selection.is_empty() || selection.eq_ignore_ascii_case("quick") {
        let covered: Vec<&str> = sweep.iter().filter_map(|s| host_of(s)).collect();
        let cheapest = HOSTS
            .iter()
            .map(|(h, _)| *h)
            .find(|h| covered.contains(h) && present(h));
        return host.is_some() && host == cheapest;
    }
    selection.split(',').map(str::trim).any(|item| {
        HOSTS.iter().any(|(h, tag)| {
            Some(*h) == host && (item.eq_ignore_ascii_case(h) || item.eq_ignore_ascii_case(tag))
        }) || item.eq_ignore_ascii_case(needle)
    })
}

/// How many cached runs are kept; older ones are deleted.
pub const KEEP_RUNS: usize = 4;

/// How long a waiter tolerates another process holding a run's lock.
const LOCK_WAIT: Duration = Duration::from_secs(90 * 60);

/// Run `binary args... --out <dir>` once and reuse the output.
///
/// The run is keyed by the SHA-256 of the binary's bytes and the arguments,
/// so a rebuilt binary never reuses a stale run. The output lands in
/// `<target>/capture-runs/<key>` and is read-only by convention: a test that
/// changes output copies it to a temp dir first. Runs are written in place
/// (not renamed into place) because the orchestrator bakes absolute paths
/// into `duckdb/views.sql`.
pub fn cached_run(binary: &Path, args: &[&str]) -> Result<PathBuf, String> {
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target"));
    cached_run_in(&target.join("capture-runs"), binary, args)
}

pub fn cached_run_in(cache_root: &Path, binary: &Path, args: &[&str]) -> Result<PathBuf, String> {
    let bytes = std::fs::read(binary).map_err(|e| format!("read {}: {e}", binary.display()))?;
    let mut h = Sha256::new();
    h.update(&bytes);
    for a in args {
        h.update([0u8]);
        h.update(a.as_bytes());
    }
    let key: String = h.finalize()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    std::fs::create_dir_all(cache_root).map_err(|e| e.to_string())?;
    let dir = cache_root.join(&key);
    let done = dir.join(".complete");
    let lock = cache_root.join(format!("{key}.lock"));
    let started = SystemTime::now();

    loop {
        if done.exists() {
            touch(&done);
            return Ok(dir);
        }
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock)
        {
            Ok(mut f) => {
                use std::io::Write;
                let _ = write!(f, "{}", std::process::id());
                drop(f);
                let result = run_into(&dir, &done, binary, args);
                let _ = std::fs::remove_file(&lock);
                if result.is_ok() {
                    prune(cache_root, &key);
                }
                return result.map(|()| dir);
            }
            Err(_) if lock_holder_is_gone(&lock) => {
                let _ = std::fs::remove_file(&lock);
            }
            Err(_) => {
                if started.elapsed().unwrap_or_default() > LOCK_WAIT {
                    return Err(format!(
                        "gave up waiting for {} after {LOCK_WAIT:?}; remove it if no run is in progress",
                        lock.display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
}

fn run_into(dir: &Path, done: &Path, binary: &Path, args: &[&str]) -> Result<(), String> {
    // A run interrupted earlier leaves a directory with no marker.
    let _ = std::fs::remove_dir_all(dir);
    let out = std::process::Command::new(binary)
        .args(args)
        .arg("--out")
        .arg(dir)
        .output()
        .map_err(|e| format!("spawn {}: {e}", binary.display()))?;
    if !out.status.success() {
        let _ = std::fs::remove_dir_all(dir);
        return Err(format!(
            "{} {args:?} failed ({}):\nstdout:\n{}\nstderr:\n{}",
            binary.display(),
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    std::fs::write(done, b"").map_err(|e| e.to_string())
}

fn touch(path: &Path) {
    if let Ok(f) = std::fs::File::options().write(true).open(path) {
        let _ = f.set_modified(SystemTime::now());
    }
}

/// Whether the process recorded in a lock file has exited.
fn lock_holder_is_gone(lock: &Path) -> bool {
    let Some(pid) = std::fs::read_to_string(lock)
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
    else {
        // Written but not yet filled in by its creator: not gone.
        return false;
    };
    if cfg!(unix) {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| !s.success())
            .unwrap_or(false)
    } else {
        false
    }
}

/// Delete all but the `KEEP_RUNS` most recently used runs, never `keep`
/// and never one whose lock is held.
fn prune(cache_root: &Path, keep: &str) {
    let Ok(entries) = std::fs::read_dir(cache_root) else {
        return;
    };
    let mut runs: Vec<(SystemTime, PathBuf, String)> = entries
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_string();
            let used = std::fs::metadata(e.path().join(".complete"))
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            Some((used, e.path(), name))
        })
        .collect();
    // `keep` first, then most recently used (the sort is stable).
    runs.sort_by_key(|r| std::cmp::Reverse(r.0));
    runs.sort_by_key(|r| r.2 != keep);
    for (i, (_, path, name)) in runs.into_iter().enumerate() {
        if i < KEEP_RUNS {
            continue;
        }
        if cache_root.join(format!("{name}.lock")).exists() {
            continue;
        }
        let _ = std::fs::remove_dir_all(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SWEEP: &[&str] = &["DESKTOP", "STCL1", "STDC1"];

    #[test]
    fn quick_runs_only_the_cheapest_present_host() {
        let all = |_: &str| true;
        assert!(selected("DESKTOP", SWEEP, "", all));
        assert!(!selected("STDC1", SWEEP, "quick", all));
        // DESKTOP absent: STDC1 is next cheapest.
        let no_desktop = |h: &str| h != "DESKTOP";
        assert!(selected("STDC1", SWEEP, "", no_desktop));
        assert!(!selected("STCL1", SWEEP, "", no_desktop));
        // A sweep without DESKTOP starts at its own cheapest.
        assert!(selected("STDC1", &["STCL1", "STDC1"], "quick", all));
        // Collection prefixes name their host.
        assert!(selected("Collection-DESKTOP", SWEEP, "", all));
    }

    #[test]
    fn all_and_lists_of_names_and_tags() {
        let all = |_: &str| true;
        assert!(selected("STCL1", SWEEP, "all", all));
        assert!(selected("STCL1", SWEEP, "win10", all));
        assert!(selected("STDC1", SWEEP, "win11, STDC1", all));
        assert!(!selected("STCL1", SWEEP, "win11,STDC1", all));
        assert!(selected("DESKTOP", SWEEP, "WIN11", all));
    }

    /// A stand-in orchestrator: counts its invocations and writes a file
    /// into the directory it is handed with `--out`.
    #[cfg(unix)]
    fn fake_binary(dir: &Path, counter: &Path, tag: &str) -> PathBuf {
        let bin = dir.join("fake.sh");
        crate::synthetic::write_executable(
            &bin,
            &format!(
                "#!/bin/sh\n# {tag}\necho x >> '{}'\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = --out ]; then mkdir -p \"$2\"; echo {tag} > \"$2/produced\"; fi\n  shift\ndone\n",
                counter.display()
            ),
        );
        bin
    }

    #[cfg(unix)]
    fn runs(counter: &Path) -> usize {
        std::fs::read_to_string(counter)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }

    #[cfg(unix)]
    #[test]
    fn a_cached_run_executes_once_and_is_reused() {
        let td = tempfile::tempdir().unwrap();
        let counter = td.path().join("count");
        let bin = fake_binary(td.path(), &counter, "v1");
        let cache = td.path().join("cache");

        let a = cached_run_in(&cache, &bin, &["run", "X", "--only", "pe"]).unwrap();
        let b = cached_run_in(&cache, &bin, &["run", "X", "--only", "pe"]).unwrap();
        assert_eq!(a, b);
        assert_eq!(runs(&counter), 1);
        assert_eq!(
            std::fs::read_to_string(a.join("produced")).unwrap().trim(),
            "v1"
        );

        // Different arguments are a different run.
        let c = cached_run_in(&cache, &bin, &["run", "X", "--only", "mft"]).unwrap();
        assert_ne!(a, c);
        assert_eq!(runs(&counter), 2);
    }

    #[cfg(unix)]
    #[test]
    fn a_rebuilt_binary_does_not_reuse_a_stale_run() {
        let td = tempfile::tempdir().unwrap();
        let counter = td.path().join("count");
        let cache = td.path().join("cache");
        let v1 = fake_binary(td.path(), &counter, "v1");
        let a = cached_run_in(&cache, &v1, &["run", "X"]).unwrap();
        // Rebuilt in place: same path, new content.
        let v2 = fake_binary(td.path(), &counter, "v2");
        assert_eq!(v1, v2);
        let b = cached_run_in(&cache, &v2, &["run", "X"]).unwrap();
        assert_ne!(a, b);
        assert_eq!(
            std::fs::read_to_string(b.join("produced")).unwrap().trim(),
            "v2"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_failed_run_is_an_error_and_is_not_cached() {
        let td = tempfile::tempdir().unwrap();
        let bin = td.path().join("fail.sh");
        crate::synthetic::write_executable(&bin, "#!/bin/sh\necho boom >&2\nexit 3\n");
        let cache = td.path().join("cache");
        let err = cached_run_in(&cache, &bin, &["run"]).unwrap_err();
        assert!(err.contains("boom"), "{err}");
        let left: Vec<_> = std::fs::read_dir(&cache)
            .map(|d| d.flatten().collect())
            .unwrap_or_default();
        assert!(left.is_empty(), "failed run left {left:?}");
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_callers_share_one_run() {
        let td = tempfile::tempdir().unwrap();
        let counter = td.path().join("count");
        let path = td.path().join("slow.sh");
        crate::synthetic::write_executable(
            &path,
            &format!(
                "#!/bin/sh\necho x >> '{}'\nsleep 1\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = --out ]; then mkdir -p \"$2\"; fi\n  shift\ndone\n",
                counter.display()
            ),
        );
        let cache = td.path().join("cache");
        let dirs: Vec<PathBuf> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..4)
                .map(|_| s.spawn(|| cached_run_in(&cache, &path, &["run"]).unwrap()))
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(dirs.windows(2).all(|w| w[0] == w[1]));
        assert_eq!(runs(&counter), 1);
    }

    #[cfg(unix)]
    #[test]
    fn the_cache_keeps_only_the_newest_runs() {
        let td = tempfile::tempdir().unwrap();
        let counter = td.path().join("count");
        let bin = fake_binary(td.path(), &counter, "v1");
        let cache = td.path().join("cache");
        for i in 0..(KEEP_RUNS + 3) {
            let arg = format!("a{i}");
            cached_run_in(&cache, &bin, &["run", &arg]).unwrap();
        }
        let kept = std::fs::read_dir(&cache).unwrap().count();
        assert_eq!(kept, KEEP_RUNS);
    }
}
