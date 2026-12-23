use super::config::{HayabusaConfig, ResolvedConfig};
use super::invoke::{
    files_with_prefix, find_bin, invoke, path_if_exists, CapturedOutput, Invoked, ResolvedBin,
    VERSION_TIMEOUT,
};
use super::registry;
use super::report::{cancelled, not_found, skipped, ExternalToolReport};
use super::tool::{Artifacts, ExternalTool, HostContext, Invocation, OutputDirPolicy, OutputSpec};
use super::tools::hayabusa::Hayabusa;
use crate::cancel::{CancelToken, NOT_STARTED};
use crate::capture::HostCapture;
use crate::progress_json::{self, Event, ProgressJson, ToolStatus};
use crate::velo::proclog::ProcessLog;
use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

/// Lexically collapse `.` and `..` components out of `path`, without
/// touching the filesystem (so it works on a path that doesn't exist yet,
/// unlike `Path::canonicalize`). `PathBuf::join` never does this on its
/// own: joining a tool's directory onto a literal `"./rules/config"` leaves
/// a `./` sitting in the middle of the result. That is harmless to the OS,
/// but it lands verbatim in `process_logs/*.log` and in the tool's own
/// error text, where it reads like a path-construction bug rather than the
/// deliberate join it is.
fn lexically_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir
                if matches!(out.components().next_back(), Some(Component::Normal(_))) =>
            {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Resolve `path` to an absolute path without requiring it to exist —
/// `std::fs::canonicalize` is the wrong tool here because several of the
/// paths this feeds (`host_dir`, `velo_dir`, a `work_dir` under either)
/// deliberately don't exist yet at this point; `prepare_dir` creates them
/// later.
///
/// Every external tool is invoked with its cwd set to its own install
/// directory, not the caller's (`invoke::invoke`'s `cmd.current_dir(parent)`
/// — Takajo refuses to run otherwise). A relative path baked into an
/// invocation's arguments before that cwd change then resolves against the
/// *tool's* directory instead of the one the user meant — `TriageSuite run
/// "test captures/..."` sent Hayabusa `--directory` pointed at its own
/// install directory, which matched nothing and silently produced zero
/// hits rather than an error. Every `plan()` in this module must see only
/// absolute paths so no tool can reproduce that class of bug from inside
/// its own `plan()`.
fn absolutize(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| lexically_normalize(&cwd.join(path)))
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

/// Resolve a Hayabusa-relative config path (`rules`/`rules_config`) against
/// Hayabusa's own install directory, *not* the invocation's cwd.
///
/// These are the one class of path this module deliberately does NOT run
/// through `absolutize`. Hayabusa ships its `rules/` (and `rules/config/`)
/// directories alongside its own binary, and — like every external tool —
/// runs with its cwd already set to that directory
/// (`invoke::invoke`'s `cmd.current_dir(parent)`), so the shipped
/// `triage.example.toml`'s `rules_config = "./rules/config"` is written to
/// resolve there by design, not against wherever the user happened to run
/// `triage` from. Feeding it through `absolutize` instead — resolving it
/// against the invocation cwd like the capture/output paths — was a
/// regression: it broke that exact config for anyone who runs `triage` from
/// outside Hayabusa's install directory, the common case.
///
/// Only a relative value is touched; an already-absolute one, or one that
/// can't be resolved because Hayabusa's binary itself can't be found (or
/// resolves to something with no parent directory), passes through
/// unchanged — the tool itself is left to report what's actually wrong with
/// it rather than this function guessing.
pub(crate) fn resolve_hayabusa_relative(
    value: &Option<String>,
    hayabusa_dir: Option<&Path>,
) -> Option<String> {
    let raw = value.as_deref()?;
    let path = Path::new(raw);
    if path.is_absolute() {
        return Some(raw.to_string());
    }
    match hayabusa_dir {
        Some(dir) => Some(
            lexically_normalize(&dir.join(path))
                .to_string_lossy()
                .into_owned(),
        ),
        None => Some(raw.to_string()),
    }
}

/// Create whatever the invocation's policy says the driver owns. Errors are
/// swallowed deliberately: if the directory can't be made, the tool itself will
/// fail with a far more specific message than we could invent here.
fn prepare_dir(inv: &Invocation) {
    match inv.dir_policy {
        OutputDirPolicy::CreateIfMissing => {
            let _ = std::fs::create_dir_all(&inv.work_dir);
        }
        OutputDirPolicy::ToolCreatesLeaf => {
            if let Some(parent) = inv.work_dir.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
    }
}

fn discover(spec: &OutputSpec) -> Vec<PathBuf> {
    match spec {
        OutputSpec::Path(path) => path_if_exists(path),
        OutputSpec::PrefixedIn { dir, prefix } => files_with_prefix(dir, prefix),
    }
}

/// Where one host's external tools write: the output root, the host's Velo
/// collection directory (`None` under `--layout native`), and whether
/// existing output may be replaced.
#[derive(Debug, Clone, Copy)]
pub struct OutputTarget<'a> {
    pub out_root: &'a Path,
    pub collection_dir: Option<&'a Path>,
    pub overwrite: bool,
}

/// The external tools' binaries, looked up once for the whole run so that
/// every host uses the same ones.
#[derive(Debug, Default)]
pub struct ToolBins(HashMap<&'static str, ToolBin>);

#[derive(Debug)]
struct ToolBin {
    resolved: ResolvedBin,
    /// `Some(None)` when the binary was asked and did not say.
    version: OnceLock<Option<String>>,
}

impl ToolBins {
    /// Look for the binary of every tool that `cfg` enables.
    pub fn find(cfg: &ResolvedConfig) -> Self {
        let enabled = registry::ALL.iter().filter(|tool| tool.enabled(cfg));
        ToolBins(
            enabled
                .filter_map(|tool| {
                    let bin = ToolBin {
                        resolved: find_bin(*tool, cfg)?,
                        version: OnceLock::new(),
                    };
                    Some((tool.key(), bin))
                })
                .collect(),
        )
    }

    fn get(&self, key: &str) -> Option<&ToolBin> {
        self.0.get(key)
    }
}

impl ToolBin {
    /// What the binary says its version is. It is asked once per run, and not
    /// at all once the run is cancelled, when nothing more may start.
    fn version(&self, cancel: &CancelToken) -> Option<String> {
        if self.version.get().is_none() && cancel.is_cancelled() {
            return None;
        }
        self.version
            .get_or_init(|| {
                triage_tools::probe_version(&self.resolved.path, VERSION_TIMEOUT, &|| {
                    cancel.is_cancelled()
                })
                .ok()
            })
            .clone()
    }
}

/// Walk the external-tool registry once for one host, after that host's
/// in-process tools finish.
///
/// Registry order is execution order, report order, and dependency order all at
/// once: a tool's `requires()` slot is satisfied only from artifacts published by
/// tools already visited, so there is no second pass and no dependency graph.
///
/// Per tool the gates run in a fixed order that is itself load-bearing —
/// enabled, then prerequisite, then binary resolution, then plan. Checking the
/// prerequisite before resolving the binary is why a tool with nothing to consume
/// reports "skipped" rather than "not found on PATH", even when both are true.
///
/// One report per invocation attempted; a tool that is disabled contributes none,
/// and a tool that can't run contributes exactly one explaining why.
///
/// `target.collection_dir` is `Some(<Processed-HOST-stamp>)` under `--layout velo`
/// and `None` under `--layout native` — the same collection directory
/// `crate::velo::collection_dir_for` produces for `main.rs`'s process-log,
/// source-hash-log, and SysInfo gating. It serves two purposes here: process
/// logs (below) and, via `HostContext::velo_dir`, the Velo-category
/// placement of tools like Hayabusa and Takajo whose output belongs under
/// `<collection_dir>/<Category>` rather than the native `host_dir`.
///
/// Every invocation that actually ran a process gets its real stdout/stderr
/// written to `process_logs/<report_name>.log` when `collection_dir` is
/// `Some`; a tool that never started one (disabled, not found, or skipped
/// for a missing prerequisite) has no process output to write and gets no
/// log file.
///
/// `progress` is the `--progress-json` stream, keyed by the tool's `--skip`
/// key: `tool_started` before each invocation and `tool_finished` after it,
/// so a tool with several invocations (Hayabusa) reports one pair per
/// invocation. A tool that never starts a process (`skipped`, `not_found`)
/// reports only its `tool_finished`.
///
/// `bins` is `ToolBins::find` of the same config. A report of a process that
/// was launched, or failed to launch, names its binary. The version is asked
/// for after the tool's first invocation, so that it delays neither that nor
/// a cancel.
///
/// `cancel` is checked before every tool and every invocation: once the run
/// is cancelled nothing more starts, and each tool still to come reports one
/// `cancelled` result (a manifest entry carrying `NOT_STARTED` and
/// a `tool_finished` with status `cancelled`). An invocation that is running
/// when the run is cancelled is killed (`invoke`) and reports `cancelled` too.
pub fn run_external_tools_for_host(
    resolved: &ResolvedConfig,
    bins: &ToolBins,
    host: &HostCapture,
    target: &OutputTarget,
    progress: Option<&ProgressJson>,
    cancel: &CancelToken,
) -> Vec<ExternalToolReport> {
    let OutputTarget {
        out_root,
        collection_dir,
        overwrite,
    } = *target;
    let mut reports = Vec::new();
    let mut artifacts = Artifacts::default();
    // Every path a tool's `plan()` sees must already be absolute — see
    // `absolutize`'s doc comment — so this is resolved once, here, rather
    // than repeated (or, worse, missed) in each tool's own `plan()`.
    let host = HostCapture {
        artifact_root: absolutize(&host.artifact_root),
        ..host.clone()
    };
    let out_root = absolutize(out_root);
    let collection_dir = collection_dir.map(absolutize);
    // Hayabusa's own install directory, for resolving its tool-relative
    // `rules`/`rules_config` config below -- see
    // `resolve_hayabusa_relative`'s doc comment for why these must NOT go
    // through `absolutize`.
    let hayabusa_dir = bins
        .get(Hayabusa.key())
        .and_then(|bin| bin.resolved.path.parent());
    let resolved = ResolvedConfig {
        hayabusa: HayabusaConfig {
            rules: resolve_hayabusa_relative(&resolved.hayabusa.rules, hayabusa_dir),
            rules_config: resolve_hayabusa_relative(&resolved.hayabusa.rules_config, hayabusa_dir),
            ..resolved.hayabusa.clone()
        },
        ..resolved.clone()
    };
    let resolved = &resolved;
    // Computed once, here: every per-host output path must derive from
    // `output_id`, never the raw hostname, so a machine collected twice keeps a
    // stable directory per collection.
    let ctx = HostContext {
        host: &host,
        host_dir: out_root.join(&host.output_id),
        velo_dir: collection_dir.clone(),
    };

    for tool in registry::ALL {
        if !tool.enabled(resolved) {
            continue;
        }

        let finished =
            |status: ToolStatus, duration_ms: u64, message: Option<String>| Event::ToolFinished {
                host: host.host.clone(),
                output_id: host.output_id.clone(),
                tool: tool.key().to_string(),
                status,
                rows: None,
                duration_ms,
                message,
            };

        if cancel.is_cancelled() {
            reports.push(cancelled(tool.key()));
            progress_json::emit(progress, || {
                finished(ToolStatus::Cancelled, 0, Some(NOT_STARTED.to_string()))
            });
            continue;
        }

        if let Some(req) = tool.requires() {
            if artifacts.get(req.slot).is_none() {
                reports.push(skipped(req.report_name, req.skipped_message));
                progress_json::emit(progress, || {
                    finished(
                        ToolStatus::Skipped,
                        0,
                        Some(req.skipped_message.to_string()),
                    )
                });
                continue;
            }
        }

        let Some(bin) = bins.get(tool.key()) else {
            reports.push(not_found(tool.key()));
            progress_json::emit(progress, || {
                finished(
                    ToolStatus::NotFound,
                    0,
                    Some(format!("binary not found: {}", tool.bin(resolved))),
                )
            });
            continue;
        };

        for inv in tool.plan(resolved, &ctx, &artifacts) {
            if cancel.is_cancelled() {
                reports.push(cancelled(inv.report_name));
                progress_json::emit(progress, || {
                    finished(ToolStatus::Cancelled, 0, Some(NOT_STARTED.to_string()))
                });
                continue;
            }
            prepare_dir(&inv);
            let outputs = &inv.outputs;
            progress_json::emit(progress, || Event::ToolStarted {
                host: host.host.clone(),
                output_id: host.output_id.clone(),
                tool: tool.key().to_string(),
            });
            let started = std::time::Instant::now();
            let Invoked {
                mut report,
                captured,
                cancelled,
            } = invoke(
                &bin.resolved.path,
                &inv.args,
                inv.report_name,
                cancel,
                || discover(outputs),
            );
            progress_json::emit(progress, || {
                let status = if cancelled {
                    ToolStatus::Cancelled
                } else if report.error.is_none() {
                    ToolStatus::Ok
                } else {
                    ToolStatus::Failed
                };
                finished(
                    status,
                    progress_json::millis(started.elapsed()),
                    report.error.clone(),
                )
            });
            write_process_log(
                collection_dir.as_deref(),
                &bin.resolved.path,
                &inv.args,
                &report,
                &captured,
                overwrite,
            );
            // Publish on a real filesystem check, not on the exit status: a tool
            // can report success and still write nothing.
            if let Some(publish) = &inv.publishes {
                if publish.path.is_file() {
                    artifacts.publish(publish.slot, publish.path.clone());
                }
            }
            report.bin = Some(bin.resolved.path.clone());
            report.bin_source = Some(bin.resolved.source);
            if report.invoked {
                report.version = bin.version(cancel);
            }
            reports.push(report);
        }
    }

    reports
}

/// Write one invocation's real stdout/stderr to `process_logs/<report_name>.log`,
/// headed by the exact command line that was run (binary + args, no
/// environment — this process never sets any tool-specific env vars, and
/// logging the ambient environment would risk leaking secrets that happen to
/// be set in it). Best-effort like every other process-log write
/// (`ProcessLog::line`'s doc comment): a full disk or an unwritable output
/// root must not turn a successful external-tool run into a failed one, so
/// `ProcessLog::open` failing here is silently skipped rather than surfaced.
fn write_process_log(
    process_log_dir: Option<&Path>,
    bin: &Path,
    args: &[OsString],
    report: &ExternalToolReport,
    captured: &CapturedOutput,
    overwrite: bool,
) {
    let Some(dir) = process_log_dir else { return };
    // `write_process_log` is only ever reached for a report `invoke` (above,
    // at this function's one call site) actually produced -- a disabled,
    // not-found, or prerequisite-skipped tool `continue`s earlier in
    // `run_external_tools_for_host` and never gets here. So `invoke` *was*
    // called; what `!report.invoked` catches is its `Err(e)` arm
    // (`invoke.rs`) -- the process never started (e.g. exec permission
    // denied), so there is genuinely no stdout/stderr to have captured, and
    // the failure itself is already in `report.error`.
    if !report.invoked {
        return;
    }
    // One log per `report_name`, and every `Invocation` in the registry
    // carries a distinct one (Hayabusa's three plan arms are `hayabusa-csv`,
    // `hayabusa-json` and `hayabusa-logon-summary`), so this never reopens a
    // path it wrote earlier in the same run -- which is why it can hold
    // `ProcessLog::open` to the same `--overwrite` contract as every other
    // output rather than needing an append mode.
    let Ok(mut log) = ProcessLog::open(dir, &report.tool, overwrite) else {
        return;
    };
    let command_line: String = std::iter::once(bin.to_string_lossy().into_owned())
        .chain(args.iter().map(|a| a.to_string_lossy().into_owned()))
        .collect::<Vec<_>>()
        .join(" ");
    log.line(&format!("--- command ---\n{command_line}"));
    log.line("--- stdout ---");
    log.line(&captured.stdout);
    log.line("--- stderr ---");
    log.line(&captured.stderr);
    if let Some(exit_code) = report.exit_code {
        log.line(&format!("exit code: {exit_code}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture::test_host;
    use std::fs;
    use tempfile::TempDir;
    #[cfg(unix)]
    use triage_testkit::synthetic::{write_executable, write_stub};

    #[test]
    fn lexically_normalize_strips_current_dir_components() {
        assert_eq!(
            lexically_normalize(Path::new("/a/./b/./c")),
            Path::new("/a/b/c")
        );
    }

    #[test]
    fn lexically_normalize_collapses_parent_dir_against_a_normal_component() {
        assert_eq!(
            lexically_normalize(Path::new("/a/b/../c")),
            Path::new("/a/c")
        );
    }

    /// A leading `..` with nothing to collapse against is kept, not
    /// dropped -- this is a lexical (string-level) normalization, not a
    /// filesystem resolution, so it must not silently change what a
    /// genuinely-escaping relative path means.
    #[test]
    fn lexically_normalize_keeps_a_leading_parent_dir() {
        assert_eq!(
            lexically_normalize(Path::new("../a/b")),
            Path::new("../a/b")
        );
    }

    #[test]
    fn lexically_normalize_is_a_no_op_on_an_already_clean_path() {
        assert_eq!(
            lexically_normalize(Path::new("/a/b/c")),
            Path::new("/a/b/c")
        );
    }

    /// A config whose only difference from the defaults is that the two
    /// binaries resolve to the given paths.
    #[cfg(unix)]
    fn config_with_bins(hayabusa: &Path, takajo: &Path) -> ResolvedConfig {
        let mut resolved = ResolvedConfig::default();
        resolved.hayabusa.bin = hayabusa.to_str().unwrap().to_string();
        resolved.takajo.bin = takajo.to_str().unwrap().to_string();
        resolved
    }

    /// A config that runs exactly one invocation: hayabusa-csv against `bin`.
    #[cfg(unix)]
    fn csv_only_config(bin: &Path) -> ResolvedConfig {
        let mut resolved = ResolvedConfig::default();
        resolved.hayabusa.bin = bin.to_str().unwrap().to_string();
        resolved.hayabusa.json = false;
        resolved.hayabusa.logon_summary = false;
        resolved.takajo.enabled = false;
        resolved
    }

    #[cfg(unix)]
    fn stub_dir(td: &TempDir) -> PathBuf {
        let dir = td.path().join("bin");
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[cfg(unix)]
    #[test]
    fn chains_takajo_off_hayabusas_jsonl_output() {
        let td = TempDir::new().unwrap();
        let stubs = stub_dir(&td);
        let resolved = config_with_bins(
            &write_stub(&stubs, "hayabusa", "--output", false),
            &write_stub(&stubs, "takajo", "-o", true),
        );
        let out_root = td.path().join("out");

        let reports = run_external_tools_for_host(
            &resolved,
            &ToolBins::find(&resolved),
            &test_host(td.path()),
            &OutputTarget {
                out_root: &out_root,
                collection_dir: None,
                overwrite: false,
            },
            None,
            &CancelToken::new(),
        );

        let names: Vec<&str> = reports.iter().map(|r| r.tool.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "hayabusa-csv",
                "hayabusa-json",
                "hayabusa-logon-summary",
                "takajo-automagic"
            ]
        );
        for r in &reports {
            assert!(r.found, "{}: expected found", r.tool);
            assert!(r.invoked, "{}: expected invoked", r.tool);
            assert_eq!(r.exit_code, Some(0), "{}: expected exit 0", r.tool);
            assert!(
                r.error.is_none(),
                "{}: unexpected error {:?}",
                r.tool,
                r.error
            );
        }
        assert!(out_root.join("H/Hayabusa/timeline.csv").is_file());
        assert!(out_root.join("H/Hayabusa/timeline.jsonl").is_file());
        // The generic stub writes a single flat file at whatever path follows
        // `--output`, unlike real Hayabusa's two `<prefix>-*.csv` files — enough to
        // exercise files_with_prefix's discovery without needing the real binary.
        assert!(out_root.join("H/Hayabusa/logon-summary").is_file());
        assert!(out_root.join("H/Takajo/report.txt").is_file());
    }

    /// Real Takajo (2.16.1) `automagic -o` refuses to run if the target directory
    /// already exists ("Please specify a new folder name") — it creates the leaf
    /// directory itself and expects only the parent to exist. This stub reproduces
    /// that: it fails if its `-o` target directory is already present.
    #[cfg(unix)]
    #[test]
    fn does_not_pre_create_the_takajo_output_directory() {
        let td = TempDir::new().unwrap();
        let stubs = stub_dir(&td);
        let takajo_stub = stubs.join("takajo");
        write_executable(
            &takajo_stub,
            "#!/bin/sh\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"-o\" ]; then\n    if [ -d \"$a\" ]; then\n      echo \"directory already exists: $a\" >&2\n      exit 1\n    fi\n    mkdir -p \"$a\"\n    echo stub > \"$a/report.txt\"\n  fi\n  prev=\"$a\"\ndone\nexit 0\n",
        );
        let resolved = config_with_bins(
            &write_stub(&stubs, "hayabusa", "--output", false),
            &takajo_stub,
        );
        let out_root = td.path().join("out");

        let reports = run_external_tools_for_host(
            &resolved,
            &ToolBins::find(&resolved),
            &test_host(td.path()),
            &OutputTarget {
                out_root: &out_root,
                collection_dir: None,
                overwrite: false,
            },
            None,
            &CancelToken::new(),
        );

        let takajo_report = reports
            .iter()
            .find(|r| r.tool == "takajo-automagic")
            .unwrap();
        assert_eq!(
            takajo_report.exit_code,
            Some(0),
            "report: {takajo_report:?}"
        );
        assert!(out_root.join("H/Takajo/report.txt").is_file());
    }

    /// Real Takajo (2.16.1) checks that its own executable exists relative to the
    /// process's current working directory and refuses to run otherwise — it must be
    /// invoked with cwd set to its own install directory, regardless of the absolute
    /// paths passed via `-t`/`-o`. This stub reproduces that requirement: it only
    /// succeeds when invoked with cwd == its own directory.
    #[cfg(unix)]
    #[test]
    fn invokes_the_tool_with_cwd_set_to_its_own_directory() {
        let td = TempDir::new().unwrap();
        let stubs = stub_dir(&td);
        let expected_cwd = stubs.canonicalize().unwrap();
        let bin = stubs.join("cwd-sensitive-tool");
        write_executable(
            &bin,
            &format!(
                "#!/bin/sh\nif [ \"$(pwd -P)\" != \"{}\" ]; then\n  echo \"wrong cwd: $(pwd -P)\" >&2\n  exit 1\nfi\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"--output\" ]; then\n    echo stub > \"$a\"\n  fi\n  prev=\"$a\"\ndone\nexit 0\n",
                expected_cwd.display()
            ),
        );
        let resolved = csv_only_config(&bin);

        let reports = run_external_tools_for_host(
            &resolved,
            &ToolBins::find(&resolved),
            &test_host(td.path()),
            &OutputTarget {
                out_root: &td.path().join("out"),
                collection_dir: None,
                overwrite: false,
            },
            None,
            &CancelToken::new(),
        );

        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].exit_code, Some(0), "report: {:?}", reports[0]);
        assert!(
            reports[0].error.is_none(),
            "unexpected error: {:?}",
            reports[0].error
        );
    }

    /// A relative `hayabusa.rules_config` must resolve against Hayabusa's own
    /// install directory, NOT the process's invocation cwd -- the regression
    /// this guards against had it resolving against the latter, breaking the
    /// shipped `triage.example.toml`'s `rules_config = "./rules/config"` for
    /// anyone who runs `triage` from anywhere but Hayabusa's own directory.
    /// The stub fails loudly if `--rules-config`'s value is anything other
    /// than `<hayabusa's own dir>/rules/config`, and this test's invocation
    /// cwd (the test process's cwd) is asserted to differ from that
    /// directory, so a regression back to cwd-relative resolution cannot
    /// pass by accident.
    #[cfg(unix)]
    #[test]
    fn relative_rules_config_resolves_against_hayabusas_own_directory() {
        let td = TempDir::new().unwrap();
        let stubs = stub_dir(&td);
        // `resolve_hayabusa_relative` joins onto the bin's own
        // (uncanonicalized) parent directory, exactly as `resolve_bin`
        // returns it for an explicit path -- so the expectation here must
        // match that (no canonicalized symlink resolution), but WITHOUT the
        // literal "./" `lexically_normalize` strips out before this reaches
        // the tool's argv.
        let expected = stubs.join("rules/config");
        assert_ne!(
            stubs.canonicalize().unwrap(),
            std::env::current_dir().unwrap(),
            "test setup must not coincide with the real regression's blind spot"
        );
        let bin = stubs.join("hayabusa");
        write_executable(
            &bin,
            &format!(
                "#!/bin/sh\nprev=\"\"\nfor a in \"$@\"; do\n  if [ \"$prev\" = \"--rules-config\" ]; then\n    if [ \"$a\" != \"{expected}\" ]; then\n      echo \"wrong --rules-config: $a\" >&2\n      exit 1\n    fi\n  fi\n  if [ \"$prev\" = \"--output\" ]; then\n    echo stub > \"$a\"\n  fi\n  prev=\"$a\"\ndone\nexit 0\n",
                expected = expected.display()
            ),
        );
        let mut resolved = csv_only_config(&bin);
        resolved.hayabusa.rules_config = Some("./rules/config".to_string());

        let reports = run_external_tools_for_host(
            &resolved,
            &ToolBins::find(&resolved),
            &test_host(td.path()),
            &OutputTarget {
                out_root: &td.path().join("out"),
                collection_dir: None,
                overwrite: false,
            },
            None,
            &CancelToken::new(),
        );

        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].exit_code, Some(0), "report: {:?}", reports[0]);
        assert!(
            reports[0].error.is_none(),
            "unexpected error: {:?}",
            reports[0].error
        );
    }

    /// Exercises `invoke`'s `Err(e)` spawn-failure arm -- the one branch
    /// `write_process_log`'s `!report.invoked` check actually catches
    /// (`driver.rs`'s doc comment on that check). `resolve_bin` accepts this
    /// path (it's a regular file at an explicit path), but `Command::output`
    /// fails to spawn it because it isn't executable, so the process never
    /// starts: `found: true`, `invoked: false`, an error, and -- the point of
    /// this test -- no `process_logs/<tool>.log` written, since there is no
    /// process output to have captured.
    #[cfg(unix)]
    #[test]
    fn a_spawn_failure_is_reported_and_writes_no_process_log() {
        use std::os::unix::fs::PermissionsExt;

        let td = TempDir::new().unwrap();
        let stubs = stub_dir(&td);
        let not_executable = stubs.join("hayabusa");
        fs::write(&not_executable, b"not a real binary\n").unwrap();
        fs::set_permissions(&not_executable, std::fs::Permissions::from_mode(0o644)).unwrap();
        let resolved = csv_only_config(&not_executable);
        let process_log_dir = td.path().join("collection");

        let reports = run_external_tools_for_host(
            &resolved,
            &ToolBins::find(&resolved),
            &test_host(td.path()),
            &OutputTarget {
                out_root: &td.path().join("out"),
                collection_dir: Some(&process_log_dir),
                overwrite: false,
            },
            None,
            &CancelToken::new(),
        );

        assert_eq!(reports.len(), 1);
        assert!(reports[0].found, "resolve_bin should still find the path");
        assert!(
            !reports[0].invoked,
            "a process that never started must report invoked: false"
        );
        assert!(reports[0].error.is_some(), "the spawn failure must surface");
        assert!(
            !process_log_dir
                .join("process_logs/hayabusa-csv.log")
                .exists(),
            "no process output was captured, so no process log should be written"
        );
    }

    #[test]
    fn hayabusa_not_found_reports_and_skips_takajo() {
        let td = TempDir::new().unwrap();
        let mut resolved = ResolvedConfig::default();
        resolved.hayabusa.bin = "definitely-not-a-real-binary-xyz123".to_string();

        let reports = run_external_tools_for_host(
            &resolved,
            &ToolBins::find(&resolved),
            &test_host(td.path()),
            &OutputTarget {
                out_root: &td.path().join("out"),
                collection_dir: None,
                overwrite: false,
            },
            None,
            &CancelToken::new(),
        );

        assert_eq!(reports.len(), 2); // hayabusa "not found" + takajo "skipped"
        assert_eq!(reports[0].tool, "hayabusa");
        assert!(!reports[0].found);
        assert_eq!(reports[1].tool, "takajo-automagic");
        assert!(reports[1].error.as_deref().unwrap().contains("skipped"));
    }

    fn streamed(path: &Path) -> Vec<serde_json::Value> {
        fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// Neither tool starts a process, so each reports only `tool_finished`,
    /// under its `--skip` key rather than its manifest report name.
    #[test]
    fn a_tool_that_never_starts_streams_only_its_finish() {
        let td = TempDir::new().unwrap();
        let mut resolved = ResolvedConfig::default();
        resolved.hayabusa.bin = "definitely-not-a-real-binary-xyz123".to_string();
        let path = td.path().join("progress.jsonl");
        let progress = ProgressJson::create(&path).unwrap();

        run_external_tools_for_host(
            &resolved,
            &ToolBins::find(&resolved),
            &test_host(td.path()),
            &OutputTarget {
                out_root: &td.path().join("out"),
                collection_dir: None,
                overwrite: false,
            },
            Some(&progress),
            &CancelToken::new(),
        );

        let events = streamed(&path);
        assert_eq!(events.len(), 2, "{events:?}");
        assert_eq!(events[0]["event"], "tool_finished");
        assert_eq!(events[0]["tool"], "hayabusa");
        assert_eq!(events[0]["status"], "not_found");
        assert_eq!(events[0]["host"], "H");
        assert_eq!(events[0]["output_id"], "H");
        assert!(events[0]["rows"].is_null());
        assert_eq!(events[1]["tool"], "takajo");
        assert_eq!(events[1]["status"], "skipped");
        assert!(events[1]["message"].as_str().unwrap().contains("skipped"));
    }

    /// After a cancel no external tool starts or is even looked for: each
    /// enabled tool reports one `cancelled` result, in the manifest and the
    /// stream, ahead of the `not_found`/`skipped` gates.
    #[test]
    fn a_cancelled_run_starts_no_external_tool() {
        let td = TempDir::new().unwrap();
        let mut resolved = ResolvedConfig::default();
        resolved.hayabusa.bin = "definitely-not-a-real-binary-xyz123".to_string();
        let path = td.path().join("progress.jsonl");
        let progress = ProgressJson::create(&path).unwrap();
        let cancel = CancelToken::new();
        cancel.cancel();

        let reports = run_external_tools_for_host(
            &resolved,
            &ToolBins::find(&resolved),
            &test_host(td.path()),
            &OutputTarget {
                out_root: &td.path().join("out"),
                collection_dir: None,
                overwrite: false,
            },
            Some(&progress),
            &cancel,
        );

        let got: Vec<(&str, bool, Option<&str>)> = reports
            .iter()
            .map(|r| (r.tool.as_str(), r.invoked, r.error.as_deref()))
            .collect();
        assert_eq!(
            got,
            [
                ("hayabusa", false, Some(NOT_STARTED)),
                ("takajo", false, Some(NOT_STARTED)),
            ]
        );
        let events = streamed(&path);
        assert_eq!(events.len(), 2, "{events:?}");
        for (event, tool) in events.iter().zip(["hayabusa", "takajo"]) {
            assert_eq!(event["event"], "tool_finished");
            assert_eq!(event["tool"], tool);
            assert_eq!(event["status"], "cancelled");
            assert_eq!(event["message"], NOT_STARTED);
        }
        assert!(!td.path().join("out").exists());
    }

    /// One `tool_started`/`tool_finished` pair per invocation, keyed by the
    /// tool: Hayabusa's three invocations stream three `hayabusa` pairs.
    #[cfg(unix)]
    #[test]
    fn each_invocation_streams_a_started_and_finished_pair() {
        let td = TempDir::new().unwrap();
        let stubs = stub_dir(&td);
        let resolved = config_with_bins(
            &write_stub(&stubs, "hayabusa", "--output", false),
            &write_stub(&stubs, "takajo", "-o", true),
        );
        let path = td.path().join("progress.jsonl");
        let progress = ProgressJson::create(&path).unwrap();

        run_external_tools_for_host(
            &resolved,
            &ToolBins::find(&resolved),
            &test_host(td.path()),
            &OutputTarget {
                out_root: &td.path().join("out"),
                collection_dir: None,
                overwrite: false,
            },
            Some(&progress),
            &CancelToken::new(),
        );

        let pairs: Vec<(String, String, String)> = streamed(&path)
            .iter()
            .map(|e| {
                (
                    e["event"].as_str().unwrap().to_string(),
                    e["tool"].as_str().unwrap().to_string(),
                    e["status"].as_str().unwrap_or("").to_string(),
                )
            })
            .collect();
        let pair = |tool: &str| {
            [
                ("tool_started".to_string(), tool.to_string(), String::new()),
                (
                    "tool_finished".to_string(),
                    tool.to_string(),
                    "ok".to_string(),
                ),
            ]
        };
        let mut expected = Vec::new();
        for tool in ["hayabusa", "hayabusa", "hayabusa", "takajo"] {
            expected.extend(pair(tool));
        }
        assert_eq!(pairs, expected);
    }

    /// The version is asked for while the run goes on, so a tool that hangs
    /// on the question must not hold up a cancel.
    #[test]
    fn a_cancel_stops_asking_for_the_version() {
        let td = TempDir::new().unwrap();
        let bin = td.path().join("hayabusa-4.5.2.exe");
        fs::copy(triage_testkit::fake_github::fake_tool_path(), &bin).unwrap();
        fs::write(td.path().join("hang"), "").unwrap();
        let mut resolved = ResolvedConfig::default();
        resolved.hayabusa.bin = bin.to_str().unwrap().to_string();
        resolved.takajo.enabled = false;
        let bins = ToolBins::find(&resolved);
        let cancel = CancelToken::new();
        let canceller = cancel.clone();
        let trigger = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            canceller.cancel();
        });
        let started = std::time::Instant::now();
        assert_eq!(bins.get("hayabusa").unwrap().version(&cancel), None);
        assert!(
            started.elapsed() < VERSION_TIMEOUT / 2,
            "took {:?}",
            started.elapsed()
        );
        trigger.join().unwrap();
    }

    #[test]
    fn disabled_tools_produce_no_reports() {
        let td = TempDir::new().unwrap();
        let mut resolved = ResolvedConfig::default();
        resolved.hayabusa.enabled = false;
        resolved.takajo.enabled = false;

        let reports = run_external_tools_for_host(
            &resolved,
            &ToolBins::find(&resolved),
            &test_host(td.path()),
            &OutputTarget {
                out_root: &td.path().join("out"),
                collection_dir: None,
                overwrite: false,
            },
            None,
            &CancelToken::new(),
        );
        assert!(reports.is_empty());
    }

    /// A tool that reads stdin would block forever on an inherited terminal,
    /// with nothing in the output to say why. Every external invocation runs
    /// with stdin closed, so the read returns EOF immediately.
    #[cfg(unix)]
    #[test]
    fn external_tools_run_with_stdin_closed() {
        let td = TempDir::new().unwrap();
        let bin = stub_dir(&td).join("hayabusa");
        write_executable(&bin, "#!/bin/sh\nread line\nexit 0\n");
        let resolved = csv_only_config(&bin);

        let reports = run_external_tools_for_host(
            &resolved,
            &ToolBins::find(&resolved),
            &test_host(td.path()),
            &OutputTarget {
                out_root: &td.path().join("out"),
                collection_dir: None,
                overwrite: false,
            },
            None,
            &CancelToken::new(),
        );

        // `read` fails at EOF, so reaching `exit 0` at all proves the process was
        // never left waiting for input.
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].exit_code, Some(0), "report: {:?}", reports[0]);
    }
}
