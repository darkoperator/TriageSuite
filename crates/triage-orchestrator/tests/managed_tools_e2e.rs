//! Hayabusa and Takajo as `TriageSuite` finds them: named in the config,
//! installed in the tools folder, or on `PATH`. The installs are real ones,
//! from local release zips that hold the test kit's fake tool.

use serde_json::Value;
use std::env::consts::EXE_SUFFIX;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;
use triage_testkit::fake_github::release_zip;
use triage_testkit::synthetic::write_gate_passing_collection;
use triage_tools::{asset_suffix, install, Arch, Folder, InstallOptions, Platform, Tool};

struct Setup {
    td: TempDir,
    tools_dir: PathBuf,
    /// The only folder on `PATH`.
    path_dir: PathBuf,
}

impl Setup {
    fn new() -> Self {
        Self::with_tools_dir("tools")
    }

    fn with_tools_dir(name: &str) -> Self {
        let td = TempDir::new().unwrap();
        let tools_dir = td.path().join(name);
        let path_dir = td.path().join("on-path");
        fs::create_dir(&path_dir).unwrap();
        Setup {
            td,
            tools_dir,
            path_dir,
        }
    }

    /// Installs both tools, and returns their binaries.
    fn install(&self) -> [PathBuf; 2] {
        // Takajo has no release for some platforms; the fake one runs on this
        // machine whatever its zip says.
        let platform = Platform {
            arch: Arch::X86_64,
            ..Platform::current()
        };
        let zips = [(Tool::Hayabusa, "4.5.2"), (Tool::Takajo, "2.17.0")].map(|(tool, version)| {
            let suffix = asset_suffix(tool, platform).unwrap();
            let zip = self
                .td
                .path()
                .join(format!("{}-{version}-{suffix}.zip", tool.key()));
            fs::write(&zip, release_zip(tool.key(), version, suffix)).unwrap();
            zip
        });
        let report = install(
            &Folder::open(&self.tools_dir).unwrap(),
            None,
            &InstallOptions {
                from: zips.to_vec(),
                platform,
                ..Default::default()
            },
            &mut |_| {},
        );
        [0, 1].map(|i| {
            let bin = report.tools.get(i).and_then(|tool| tool.bin.clone());
            bin.unwrap_or_else(|| panic!("not installed: {report:#?}"))
        })
    }

    /// Where a binary on `PATH` goes. On Windows that is an `.exe`, which is
    /// looked for without its extension.
    fn on_path(&self, name: &str) -> PathBuf {
        self.path_dir.join(format!("{name}{EXE_SUFFIX}"))
    }

    fn suite<S: AsRef<OsStr>>(&self, args: impl IntoIterator<Item = S>) -> Output {
        Command::new(env!("CARGO_BIN_EXE_TriageSuite"))
            .env("TRIAGE_TOOLS_DIR", &self.tools_dir)
            .env("PATH", &self.path_dir)
            .args(args)
            .output()
            .unwrap()
    }

    fn write_config(&self, text: &str) -> PathBuf {
        let path = self.td.path().join("triage.toml");
        fs::write(&path, text).unwrap();
        path
    }

    /// The exit code and report of `config check --json`.
    fn check(&self, config: Option<&Path>) -> (Option<i32>, Value) {
        let mut args = vec![OsStr::new("config"), "check".as_ref(), "--json".as_ref()];
        args.extend(config.map(Path::as_os_str));
        let out = self.suite(args);
        let report = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"));
        (out.status.code(), report)
    }

    /// Runs over a capture (one that holds the hosts' collections) into the
    /// folder `out`, and returns the manifest's external tools, host by host.
    fn run(&self, hosts: &[&str], out: &str, config: Option<&Path>) -> Vec<Value> {
        let captures = self.td.path().join("captures");
        for host in hosts {
            write_gate_passing_collection(&captures.join(format!("Collection-{host}-2026")), host);
        }
        let out_dir = self.td.path().join(out);
        let mut args = vec![
            OsStr::new("run"),
            captures.as_os_str(),
            "--out".as_ref(),
            out_dir.as_os_str(),
            // The EVTX and hives are placeholders, which only a parser that
            // does not read them can succeed on.
            "--only".as_ref(),
            "pe".as_ref(),
            "--layout".as_ref(),
            "native".as_ref(),
        ];
        if let Some(config) = config {
            args.extend(["--config".as_ref(), config.as_os_str()]);
        }
        let output = self.suite(args);
        let manifest = fs::read(out_dir.join("run_manifest.json"))
            .unwrap_or_else(|e| panic!("no manifest ({e}): {output:?}"));
        let manifest: Value = serde_json::from_slice(&manifest).unwrap();
        let entries = manifest["hosts"].as_array().unwrap();
        assert_eq!(entries.len(), hosts.len(), "{manifest:#}");
        entries
            .iter()
            .map(|h| h["external_tools"].clone())
            .collect()
    }
}

fn json(path: &Path) -> Value {
    Value::from(path.to_str().unwrap())
}

/// How the fake tool that wrote `path` was started.
fn call(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
        .unwrap()
}

fn assert_all_ok(tools: &Value) {
    let names: Vec<_> = tools
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["tool"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "hayabusa-csv",
            "hayabusa-json",
            "hayabusa-logon-summary",
            "takajo-automagic"
        ]
    );
    for tool in tools.as_array().unwrap() {
        assert_eq!(tool["exit_code"], 0, "{tools:#}");
        assert_ne!(tool["output_paths"], serde_json::json!([]), "{tools:#}");
    }
}

#[test]
fn resolution_order_is_config_then_managed_then_path() {
    let setup = Setup::new();
    let [managed, _] = setup.install();
    let on_path = setup.on_path("hayabusa");
    fs::write(&on_path, "").unwrap();
    let configured = setup.td.path().join("my-hayabusa");
    fs::write(&configured, "").unwrap();

    let found = |config: Option<&Path>| {
        let (_, report) = setup.check(config);
        let tool = &report["tools"][0];
        assert_eq!(tool["tool"], "hayabusa");
        (tool["bin"].clone(), tool["bin_source"].clone())
    };
    let explicit = setup.write_config(&format!("[hayabusa]\nbin = '{}'\n", configured.display()));
    assert_eq!(found(Some(&explicit)), (json(&configured), "config".into()));

    assert_eq!(found(None), (json(&managed), "managed".into()));
    // The default name, written out, is still the default.
    let default = setup.write_config("[hayabusa]\nbin = \"hayabusa\"\n");
    assert_eq!(found(Some(&default)), (json(&managed), "managed".into()));

    // What the user names is never replaced by something else.
    let absent = setup.write_config("[hayabusa]\nbin = \"other-hayabusa\"\n");
    assert_eq!(found(Some(&absent)), (Value::Null, Value::Null));

    // An entry in installed.json is not enough: its binary has to be there.
    fs::remove_file(&managed).unwrap();
    assert_eq!(found(None), (json(&on_path), "path".into()));

    fs::remove_file(&on_path).unwrap();
    assert_eq!(found(None), (Value::Null, Value::Null));
}

#[test]
fn a_tools_folder_that_cannot_be_read_does_not_hide_the_path() {
    let setup = Setup::new();
    setup.install();
    fs::write(setup.tools_dir.join("installed.json"), "{").unwrap();
    let on_path = setup.on_path("hayabusa");
    fs::write(&on_path, "").unwrap();
    let (_, report) = setup.check(None);
    assert_eq!(report["tools"][0]["bin"], json(&on_path), "{report:#}");
}

#[test]
fn a_damaged_record_is_a_warning_with_the_file_and_the_remedy() {
    let setup = Setup::new();
    setup.install();
    let record = setup.tools_dir.join("installed.json");
    fs::write(&record, "{").unwrap();
    let warnings = |config: Option<&Path>| {
        let (_, report) = setup.check(config);
        let findings = report["findings"].as_array().unwrap().clone();
        findings
            .into_iter()
            .filter(|f| f["code"] == "tools_record_unreadable")
            .collect::<Vec<_>>()
    };
    let run = |config: Option<&Path>| {
        // The warning comes before the capture is looked at.
        let absent = setup.td.path().join("no-capture");
        let out = setup.td.path().join("out");
        let mut args = vec![
            OsStr::new("run"),
            absent.as_os_str(),
            "--out".as_ref(),
            out.as_os_str(),
        ];
        if let Some(config) = config {
            args.extend(["--config".as_ref(), config.as_os_str()]);
        }
        String::from_utf8(setup.suite(args).stderr).unwrap()
    };

    let found = warnings(None);
    assert_eq!(found.len(), 1, "once, not for each tool: {found:#?}");
    assert_eq!(found[0]["severity"], "warning");
    let stderr = run(None);
    for text in [found[0]["message"].as_str().unwrap(), &stderr] {
        assert!(text.contains(record.to_str().unwrap()), "{text}");
        assert!(text.contains("tools install --force"), "{text}");
    }
    assert_eq!(stderr.matches("installed.json").count(), 1, "{stderr}");

    // It does not matter to tools that are not looked for there.
    let elsewhere =
        setup.write_config("[hayabusa]\nbin = \"my-hayabusa\"\n[takajo]\nenabled = false\n");
    assert_eq!(warnings(Some(&elsewhere)), Vec::<Value>::new());
    let stderr = run(Some(&elsewhere));
    assert!(!stderr.contains("installed.json"), "{stderr}");
}

#[test]
fn a_bare_run_uses_the_managed_install() {
    let setup = Setup::new();
    let [hayabusa, takajo] = setup.install();
    let hosts = setup.run(&["WS01"], "out", None);
    assert_all_ok(&hosts[0]);
    for tool in hosts[0].as_array().unwrap() {
        let (bin, version) = match tool["tool"].as_str().unwrap() {
            "takajo-automagic" => (&takajo, "2.17.0"),
            _ => (&hayabusa, "Hayabusa v4.5.2 - Test Release"),
        };
        assert!(bin.is_absolute());
        assert_eq!(tool["bin"], json(bin));
        assert_eq!(tool["bin_source"], "managed");
        assert_eq!(tool["version"], version);
    }
    // Takajo has to run in its own folder; the fake one also insists.
    let report = setup.td.path().join("out/WS01/Takajo/report.txt");
    assert_eq!(
        fs::canonicalize(call(&report)["cwd"].as_str().unwrap()).unwrap(),
        fs::canonicalize(takajo.parent().unwrap()).unwrap()
    );
}

#[test]
fn each_version_is_asked_for_once_in_a_run() {
    let setup = Setup::new();
    let bins = setup.install();
    let logs = bins.map(|bin| bin.with_file_name("calls.log"));
    for log in &logs {
        fs::write(log, "").unwrap();
    }
    let hosts = setup.run(&["WS01", "WS02"], "out", None);
    for tools in &hosts {
        assert_all_ok(tools);
        for tool in tools.as_array().unwrap() {
            assert!(tool["version"].is_string(), "{tools:#}");
        }
    }
    let [hayabusa, takajo] = logs.map(|log| {
        let calls = fs::read_to_string(log).unwrap();
        ["--version", "help", "dfir-timeline", "automagic"]
            .map(|call| calls.lines().filter(|line| *line == call).count())
    });
    assert_eq!(hayabusa, [1, 1, 4, 0]);
    assert_eq!(takajo, [1, 0, 0, 2]);
}

#[test]
fn config_check_without_a_toml_checks_the_defaults() {
    let setup = Setup::new();
    let (code, report) = setup.check(None);
    assert_eq!(code, Some(3), "{report:#}");
    assert!(report["config"].is_null(), "{report:#}");
    assert_eq!(report["profiles"], serde_json::json!([]));
    let findings: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["code"].clone(), f["tool"].clone(), f["severity"].clone()))
        .collect();
    assert_eq!(
        findings,
        [
            ("bin_not_found".into(), "hayabusa".into(), "error".into()),
            ("bin_not_found".into(), "takajo".into(), "warning".into()),
        ]
    );

    let [hayabusa, takajo] = setup.install();
    let (code, report) = setup.check(None);
    assert_eq!(code, Some(0), "{report:#}");
    assert!(report["config"].is_null(), "{report:#}");
    let tools = report["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 3, "{report:#}");
    for (tool, key, bin, version) in [
        (
            &tools[0],
            "hayabusa",
            &hayabusa,
            "Hayabusa v4.5.2 - Test Release",
        ),
        (&tools[1], "takajo", &takajo, "2.17.0"),
    ] {
        assert_eq!(tool["tool"], key);
        assert_eq!(tool["enabled"], true);
        assert_eq!(tool["bin"], json(bin));
        assert_eq!(tool["bin_source"], "managed");
        assert_eq!(tool["version"], version);
    }
    assert_eq!(tools[0]["rules"], json(&hayabusa.with_file_name("rules")));
    assert_eq!(tools[2]["tool"], "iis");
    assert!(tools[2]["bin_source"].is_null());

    // As in a run without a config, there are no profiles to choose from.
    let out = setup.suite(["config", "check", "--profile", "quick"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

/// A report about another binary than the one that ran would be worse than
/// none, so the two may never disagree.
#[test]
fn config_check_and_the_manifest_name_the_same_binary() {
    let setup = Setup::new();
    let [managed, _] = setup.install();
    // Copies outside the tools folder, one for each other way to find it.
    let configured = setup
        .td
        .path()
        .join("mine")
        .join(managed.file_name().unwrap());
    fs::create_dir(configured.parent().unwrap()).unwrap();
    fs::copy(&managed, &configured).unwrap();
    fs::copy(&managed, setup.on_path("hayabusa")).unwrap();
    let config = setup.write_config(&format!("[hayabusa]\nbin = '{}'\n", configured.display()));

    for (source, config) in [
        ("config", Some(config.as_path())),
        ("managed", None),
        ("path", None),
    ] {
        if source == "path" {
            fs::remove_file(&managed).unwrap();
        }
        let (_, report) = setup.check(config);
        assert_eq!(report["tools"][0]["bin_source"], source, "{report:#}");
        let hosts = setup.run(&["WS01"], &format!("out-{source}"), config);
        assert_all_ok(&hosts[0]);
        for ran in hosts[0].as_array().unwrap() {
            let name = ran["tool"].as_str().unwrap();
            let key = name.split('-').next().unwrap();
            let checked = report["tools"]
                .as_array()
                .unwrap()
                .iter()
                .find(|tool| tool["tool"] == key)
                .unwrap();
            for field in ["bin", "bin_source", "version"] {
                assert!(ran[field].is_string(), "{name}: {ran:#}");
                assert_eq!(ran[field], checked[field], "{name}");
            }
        }
    }
}

#[test]
fn a_managed_path_with_spaces_and_non_ascii_stays_one_argument() {
    let setup = Setup::with_tools_dir("Ana María/my tools");
    let [hayabusa, takajo] = setup.install();
    let config = setup.write_config("[hayabusa]\nrules = \"./rules\"\n");
    let (code, report) = setup.check(Some(&config));
    assert_eq!(code, Some(0), "{report:#}");

    let hosts = setup.run(&["WS01"], "salida de Ana María", Some(&config));
    assert_all_ok(&hosts[0]);
    let tools = hosts[0].as_array().unwrap();
    assert_eq!(tools[0]["bin"], json(&hayabusa));
    assert_eq!(tools[3]["bin"], json(&takajo));

    let host_dir = setup.td.path().join("salida de Ana María/WS01");
    let value_of = |call: &Value, flag: &str| {
        let args = call["args"].as_array().unwrap();
        let at = args.iter().position(|arg| arg == flag).unwrap();
        PathBuf::from(args[at + 1].as_str().unwrap())
    };
    let timeline = host_dir.join("Hayabusa").join("timeline.jsonl");
    let hayabusa_call = call(&timeline);
    assert_eq!(
        value_of(&hayabusa_call, "--rules"),
        hayabusa.with_file_name("rules")
    );
    assert_eq!(value_of(&hayabusa_call, "--output"), timeline);
    let takajo_call = call(&host_dir.join("Takajo").join("report.txt"));
    assert_eq!(value_of(&takajo_call, "-t"), timeline);
}
