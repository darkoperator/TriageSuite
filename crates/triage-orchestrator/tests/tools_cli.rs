//! `TriageSuite tools`, against a local stand-in for GitHub and a tools folder
//! of the test's own.

use assert_cmd::Command;
use serde_json::{json, Value};
use std::ffi::OsStr;
use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Output;
use tempfile::TempDir;
use triage_testkit::fake_github::{release_zip, FakeGithub, Fault};
use triage_testkit::suite;
use triage_tools::{asset_suffix, Platform, Tool};

const RULES_REPO: &str = "Yamato-Security/hayabusa-rules";

struct Setup {
    td: TempDir,
    tools_dir: PathBuf,
    fake: FakeGithub,
    api: String,
}

impl Setup {
    /// GitHub has a release of both tools; nothing is installed.
    fn new() -> Self {
        let td = TempDir::new().unwrap();
        fs::create_dir(td.path().join("on-path")).unwrap();
        let fake = FakeGithub::start();
        let setup = Setup {
            tools_dir: td.path().join("Ana María").join("my tools"),
            api: fake.base_url(),
            td,
            fake,
        };
        setup.release(Tool::Hayabusa, "4.5.2");
        setup.release(Tool::Takajo, "2.17.0");
        setup
    }

    fn release(&self, tool: Tool, version: &str) {
        // Takajo has no release for some platforms. GitHub then lists another
        // platform's, and the suite says there is none for this one.
        let suffix = asset_suffix(tool, Platform::current()).unwrap_or("win-x64");
        let name = format!("{}-{version}-{suffix}.zip", tool.key());
        let zip = release_zip(tool.key(), version, suffix);
        self.fake
            .set_release(tool.repo(), &format!("v{version}"), vec![(name, zip)]);
    }

    /// GitHub cannot be reached from now on: nothing listens at the address.
    fn unplug(&mut self) {
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        self.api = format!("http://{}", closed.local_addr().unwrap());
    }

    fn tools<S: AsRef<OsStr>>(&self, args: impl IntoIterator<Item = S>) -> Output {
        Command::from_std(suite::command(env!("CARGO_BIN_EXE_TriageSuite")))
            .env("TRIAGE_TOOLS_DIR", &self.tools_dir)
            .env("TRIAGE_TOOLS_GITHUB_API", &self.api)
            .env("PATH", self.td.path().join("on-path"))
            .env_remove("GITHUB_TOKEN")
            .arg("tools")
            .args(args)
            .output()
            .unwrap()
    }

    /// The exit code, and the one JSON object on stdout.
    fn json<S: AsRef<OsStr>>(&self, args: impl IntoIterator<Item = S>) -> (Option<i32>, Value) {
        let out = self.tools(args);
        let json = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {out:?}"));
        (out.status.code(), json)
    }

    fn save(&self, name: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let path = self.td.path().join(name);
        fs::write(&path, contents).unwrap();
        path
    }

    fn hayabusa_zip(&self) -> PathBuf {
        let suffix = hayabusa_suffix();
        self.save(
            &format!("hayabusa-4.5.2-{suffix} (1).zip"),
            release_zip("hayabusa", "4.5.2", suffix),
        )
    }

    fn bin(&self, tool: Tool, version: &str) -> PathBuf {
        let suffix = asset_suffix(tool, Platform::current()).unwrap();
        let exe = if suffix.starts_with("win-") {
            ".exe"
        } else {
            ""
        };
        self.tools_dir
            .join(tool.key())
            .join(version)
            .join(format!("{}-{version}-{suffix}{exe}", tool.key()))
    }
}

fn hayabusa_suffix() -> &'static str {
    asset_suffix(Tool::Hayabusa, Platform::current()).unwrap()
}

fn has_takajo() -> bool {
    asset_suffix(Tool::Takajo, Platform::current()).is_some()
}

/// `args`, and a path after them.
fn with_path<'a>(args: &[&'a str], path: &'a Path) -> Vec<&'a OsStr> {
    let mut all: Vec<&OsStr> = args.iter().map(|arg| OsStr::new(*arg)).collect();
    all.push(path.as_os_str());
    all
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn rules_archive() -> Vec<u8> {
    use std::io::Write;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    zip.start_file(
        "hayabusa-rules-main/sigma/new.yml",
        zip::write::SimpleFileOptions::default(),
    )
    .unwrap();
    zip.write_all(b"title: New\n").unwrap();
    zip.finish().unwrap().into_inner()
}

#[test]
fn tools_install_then_status_json() {
    let setup = Setup::new();
    let (code, status) = setup.json(["status", "--json"]);
    // As `config check` without a Hayabusa.
    assert_eq!(code, Some(3), "{status:#}");
    assert_eq!(
        status,
        json!({
            "folder": setup.tools_dir,
            "tools": [
                {
                    "tool": "hayabusa",
                    "installed_version": null,
                    "bin": null,
                    "bin_source": null,
                    "rules_newest_utc": null,
                    "latest_version": "4.5.2",
                },
                {
                    "tool": "takajo",
                    "installed_version": null,
                    "bin": null,
                    "bin_source": null,
                    "rules_newest_utc": null,
                    "latest_version": "2.17.0",
                },
            ],
        })
    );
    assert!(!setup.tools_dir.exists(), "status only looks");

    let (code, report) = setup.json(["install", "--json"]);
    assert_eq!(code, Some(0), "{report:#}");
    assert_eq!(report["tools"][0]["tool"], "hayabusa");
    assert_eq!(report["tools"][0]["status"], "installed");
    assert_eq!(report["tools"][0]["version"], "4.5.2");
    let hayabusa = json!(setup.bin(Tool::Hayabusa, "4.5.2"));
    assert_eq!(report["tools"][0]["bin"], hayabusa);
    assert_eq!(report["rules"]["status"], "updated");
    assert_eq!(report["refused"], json!([]));
    assert_eq!(report["config"], Value::Null);
    assert!(report["findings"].is_array(), "{report:#}");

    let (code, status) = setup.json(["status", "--json"]);
    assert_eq!(code, Some(0), "{status:#}");
    let tool = &status["tools"][0];
    assert_eq!(tool["installed_version"], "4.5.2");
    assert_eq!(tool["bin"], hayabusa);
    assert_eq!(tool["bin_source"], "managed");
    assert_eq!(tool["latest_version"], "4.5.2");
    assert!(tool["rules_newest_utc"].is_string(), "{status:#}");
    assert_eq!(status.get("note"), None);
    if has_takajo() {
        assert_eq!(report["tools"][1]["status"], "installed");
        let tool = &status["tools"][1];
        assert_eq!(tool["installed_version"], "2.17.0");
        assert_eq!(tool["bin"], json!(setup.bin(Tool::Takajo, "2.17.0")));
        assert_eq!(tool["rules_newest_utc"], Value::Null);
    }

    let (code, report) = setup.json(["install", "hayabusa", "--json"]);
    assert_eq!(code, Some(0), "{report:#}");
    assert_eq!(report["tools"].as_array().unwrap().len(), 1);
    assert_eq!(report["tools"][0]["status"], "current");
}

/// Whether the managed install or the one on `PATH` is meant has to be what a
/// run would use.
#[test]
fn status_names_the_binary_that_a_run_would_use() {
    let setup = Setup::new();
    let on_path = setup
        .td
        .path()
        .join("on-path")
        .join(format!("hayabusa{}", std::env::consts::EXE_SUFFIX));
    fs::write(&on_path, "").unwrap();
    let (code, status) = setup.json(["status", "--json"]);
    assert_eq!(code, Some(0), "{status:#}");
    assert_eq!(status["tools"][0]["bin"], json!(on_path));
    assert_eq!(status["tools"][0]["bin_source"], "path");
    assert_eq!(status["tools"][0]["installed_version"], Value::Null);

    setup.tools(["install", "hayabusa"]);
    let bin = setup.bin(Tool::Hayabusa, "4.5.2");
    let (_, status) = setup.json(["status", "--json"]);
    assert_eq!(status["tools"][0]["bin"], json!(bin));

    // Recorded as installed, but gone: a run takes the other one.
    fs::remove_file(bin).unwrap();
    let (_, status) = setup.json(["status", "--json"]);
    assert_eq!(status["tools"][0]["bin_source"], "path");
    assert_eq!(status["tools"][0]["installed_version"], Value::Null);
    let note = status["note"].as_str().unwrap();
    assert!(note.contains("hayabusa 4.5.2"), "{note}");
}

#[test]
fn people_get_progress_on_stderr_and_results_with_the_licences_on_stdout() {
    let setup = Setup::new();
    let out = setup.tools(["install"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let (results, progress) = (stdout(&out), stderr(&out));
    assert!(results.contains("hayabusa 4.5.2 installed"), "{results}");
    assert!(results.contains("SHA-256"), "{results}");
    assert_eq!(results.matches("Yamato Security").count(), 1, "{results}");
    assert!(results.contains("RPL-1.5"), "{results}");
    assert_eq!(results.contains("AGPL-3.0"), has_takajo(), "{results}");
    assert!(progress.contains("hayabusa: downloading"), "{progress}");
    assert!(progress.contains("100%"), "{progress}");
    assert!(!results.contains("downloading"), "{results}");

    setup.release(Tool::Hayabusa, "4.6.0");
    let status = stdout(&setup.tools(["status"]));
    assert!(status.contains("4.5.2"), "{status}");
    assert!(status.contains("4.6.0"), "{status}");
    let results = stdout(&setup.tools(["install", "hayabusa"]));
    assert!(
        results.contains("hayabusa updated from 4.5.2 to 4.6.0"),
        "{results}"
    );
}

#[test]
fn install_with_config_writes_only_the_bins_and_keeps_comments() {
    let setup = Setup::new();
    let before = "# Acme lab\r\n\
        [hayabusa]\r\n\
        enabled = true   # always\r\n\
        bin   =   \"old\"\t# ours\r\n\
        min_level = 'low'\r\n\
        \r\n\
        # Takajo has no bin yet\r\n\
        [takajo]\r\n\
        display_table = false\r\n\
        \r\n\
        [profiles.quick.hayabusa] # fast\r\n\
        min_level = \"high\"\r\n";
    let toml = setup.save("triage.toml", before);
    let out = setup.tools(with_path(&["install", "--config"], &toml));
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(stdout(&out).contains("pins"), "{out:?}");

    let after = fs::read_to_string(&toml).unwrap();
    let parsed: toml::Table = after.parse().unwrap();
    assert_eq!(
        parsed["hayabusa"]["bin"].as_str(),
        setup.bin(Tool::Hayabusa, "4.5.2").to_str()
    );
    let mut lines: Vec<&str> = after.split("\r\n").collect();
    let changed = lines.iter().position(|l| l.contains("# ours")).unwrap();
    assert!(lines[changed].starts_with("bin   =   "), "{after}");
    assert!(lines[changed].ends_with("\t# ours"), "{after}");
    lines[changed] = "bin   =   \"old\"\t# ours";
    if has_takajo() {
        assert_eq!(
            parsed["takajo"]["bin"].as_str(),
            setup.bin(Tool::Takajo, "2.17.0").to_str()
        );
        let added = lines
            .iter()
            .position(|l| l.starts_with("bin = "))
            .unwrap_or_else(|| panic!("{after}"));
        lines.remove(added);
    }
    assert_eq!(lines.join("\r\n"), before);
}

#[test]
fn an_unparsable_toml_is_refused_and_untouched() {
    let setup = Setup::new();
    let toml = setup.save("triage.toml", "# mine\r\n[hayabusa\r\nbin = ");
    let before = fs::read(&toml).unwrap();
    let out = setup.tools(with_path(&["install", "--config"], &toml));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(stderr(&out).contains("triage.toml"), "{out:?}");
    assert_eq!(fs::read(&toml).unwrap(), before);
    assert!(!setup.tools_dir.exists(), "refused before installing");

    assert_eq!(setup.tools(["install"]).status.code(), Some(0));
    let out = setup.tools(with_path(&["use", "--config"], &toml));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(fs::read(&toml).unwrap(), before);
}

/// `run` would exit 2 on it, so it must not be reported as ready.
#[test]
fn a_config_that_a_run_rejects_is_refused_and_untouched() {
    let setup = Setup::new();
    let before = "[hayabusa]\nenabled = \"yes\"\n";
    let toml = setup.save("triage.toml", before);
    let out = setup.tools(with_path(&["install", "--config"], &toml));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(stderr(&out).contains("boolean"), "{out:?}");
    assert!(!setup.tools_dir.exists(), "refused before installing");

    assert_eq!(setup.tools(["install"]).status.code(), Some(0));
    let out = setup.tools(with_path(&["use", "--config"], &toml));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(stderr(&out).contains("boolean"), "{out:?}");
    assert_eq!(fs::read_to_string(&toml).unwrap(), before);
}

/// Installing Hayabusa alone does not excuse a TOML that stops a run because of
/// another table.
fn assert_refused_for_hayabusa_alone(config: &str, named: &str) {
    let setup = Setup::new();
    let toml = setup.save("triage.toml", config);
    let out = setup.tools(with_path(&["install", "hayabusa", "--config"], &toml));
    assert_eq!(out.status.code(), Some(2), "{config}: {out:?}");
    assert!(stderr(&out).contains(named), "{config}: {out:?}");
    assert!(!setup.tools_dir.exists(), "refused before installing");

    assert_eq!(setup.tools(["install", "hayabusa"]).status.code(), Some(0));
    let out = setup.tools(with_path(&["use", "--config"], &toml));
    assert_eq!(out.status.code(), Some(2), "{config}: {out:?}");
    assert!(stderr(&out).contains(named), "{config}: {out:?}");
    assert_eq!(fs::read_to_string(&toml).unwrap(), config);
}

#[test]
fn an_error_only_in_the_iis_detections_is_refused() {
    assert_refused_for_hayabusa_alone("[iis.detections]\nmin_level = \"bogus\"\n", "bogus");
}

#[test]
fn an_error_only_about_takajo_is_refused_when_installing_hayabusa() {
    assert_refused_for_hayabusa_alone("[takajo]\nlevel = \"bogus\"\n", "bogus");
    // Hayabusa's own setting, but it is Takajo that needs the JSON.
    assert_refused_for_hayabusa_alone("[hayabusa]\njson = false\n", "takajo");
}

/// Without a TOML there is none to call unfit for a run.
#[test]
fn takajo_alone_installs_without_a_complaint_about_hayabusa() {
    if !has_takajo() {
        return;
    }
    let setup = Setup::new();
    let (code, report) = setup.json(["install", "takajo", "--json"]);
    assert_eq!(code, Some(0), "{report:#}");
    assert_eq!(report["findings"], json!([]));

    // With one, a run would have no Hayabusa.
    let toml = setup.td.path().join("new.toml");
    let (code, report) = setup.json(with_path(
        &["install", "takajo", "--json", "--config"],
        &toml,
    ));
    assert_eq!(code, Some(3), "{report:#}");
    assert_eq!(report["config"]["tools"], json!(["takajo"]));
    assert_eq!(report["findings"][0]["code"], "bin_not_found");
}

/// Only known once Hayabusa is there, since the path is relative to it.
#[test]
fn a_config_that_names_missing_rules_exits_3() {
    let setup = Setup::new();
    let toml = setup.save("triage.toml", "[hayabusa]\nrules = \"./absent\"\n");
    let (code, report) = setup.json(with_path(&["install", "--json", "--config"], &toml));
    assert_eq!(code, Some(3), "{report:#}");
    assert_eq!(report["tools"][0]["status"], "installed");
    let findings = report["findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| f["code"] == "rules_missing"),
        "{report:#}"
    );
    let out = setup.tools(with_path(&["use", "--config"], &toml));
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(stdout(&out).contains("rules not found"), "{out:?}");
}

#[test]
fn a_rules_archive_with_config_writes_the_installed_binaries() {
    let setup = Setup::new();
    setup.tools(["install", "hayabusa"]);
    let archive = setup.save("hayabusa-rules-main.zip", rules_archive());
    let toml = setup.save("triage.toml", "# mine\n");
    let mut args = with_path(&["install", "--config"], &toml);
    args.extend([OsStr::new("--from"), archive.as_os_str()]);
    let out = setup.tools(args);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let written: toml::Table = fs::read_to_string(&toml).unwrap().parse().unwrap();
    assert_eq!(
        written["hayabusa"]["bin"].as_str(),
        setup.bin(Tool::Hayabusa, "4.5.2").to_str()
    );
}

#[test]
fn use_writes_the_installed_binaries_into_a_new_toml() {
    let setup = Setup::new();
    let toml = setup.td.path().join("new.toml");
    let out = setup.tools(with_path(&["use", "--config"], &toml));
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(stderr(&out).contains("tools install"), "{out:?}");
    assert!(!toml.exists());

    setup.tools(["install", "hayabusa"]);
    let out = setup.tools(with_path(&["use", "--config"], &toml));
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(stdout(&out).contains("pins"), "{out:?}");
    let written: toml::Table = fs::read_to_string(&toml).unwrap().parse().unwrap();
    assert_eq!(
        written["hayabusa"]["bin"].as_str(),
        setup.bin(Tool::Hayabusa, "4.5.2").to_str()
    );
    assert!(!written.contains_key("takajo"));
}

#[test]
fn no_network_status_still_reports_the_install() {
    let mut setup = Setup::new();
    setup.tools(["install"]);
    setup.unplug();
    let (code, status) = setup.json(["status", "--json"]);
    assert_eq!(code, Some(0), "{status:#}");
    let tool = &status["tools"][0];
    assert_eq!(tool["installed_version"], "4.5.2");
    assert_eq!(tool["bin_source"], "managed");
    assert_eq!(tool.get("latest_version"), None);
    let note = status["note"].as_str().unwrap();
    // One reason for both tools is said once.
    assert_eq!(note.matches("cannot reach GitHub").count(), 1, "{note}");
}

#[test]
fn install_force_repairs_a_damaged_record() {
    let setup = Setup::new();
    setup.tools(["install"]);
    let record = setup.tools_dir.join("installed.json");
    fs::write(&record, "{").unwrap();
    let (_, status) = setup.json(["status", "--json"]);
    let note = status["note"].as_str().unwrap();
    assert!(note.contains(record.to_str().unwrap()), "{note}");
    assert!(note.contains("tools install --force"), "{note}");

    let out = setup.tools(["install"]);
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    assert!(stderr(&out).contains("tools install --force"), "{out:?}");

    let out = setup.tools(["install", "--force"]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let (code, status) = setup.json(["status", "--json"]);
    assert_eq!(code, Some(0), "{status:#}");
    assert_eq!(status["tools"][0]["bin_source"], "managed");
}

#[test]
fn no_network_install_exits_3_naming_from_and_token() {
    let mut setup = Setup::new();
    setup.fake.set_fault(Some(Fault::RateLimited));
    let limited = setup.tools(["install"]);
    setup.unplug();
    let unplugged = setup.tools(["install"]);
    for out in [limited, unplugged] {
        assert_eq!(out.status.code(), Some(3), "{out:?}");
        let message = stderr(&out);
        assert!(message.contains("--from"), "{message}");
        assert!(message.contains("GITHUB_TOKEN"), "{message}");
    }
    // Behind a proxy that inspects TLS, nothing but --from works.
    let message = triage_tools::ToolsError::Network("why".to_string()).to_string();
    let at = |text| message.find(text).unwrap_or_else(|| panic!("{message}"));
    assert!(at("--from") < at("HTTPS_PROXY"), "{message}");
    assert!(at("--from") < at("GITHUB_TOKEN"), "{message}");
    let (code, report) = setup.json(["install", "--json"]);
    assert_eq!(code, Some(3), "{report:#}");
    assert_eq!(report["tools"][0]["status"], "failed");
    let message = report["tools"][0]["message"].as_str().unwrap();
    assert!(message.contains("--from"), "{message}");
    assert!(!setup.tools_dir.exists());
}

#[test]
fn zips_install_without_a_network_and_a_wrong_one_exits_2() {
    let mut setup = Setup::new();
    setup.unplug();
    let zip = setup.hayabusa_zip();
    let text = setup.save("notes.zip", "not a zip");

    let mut args = with_path(&["install", "--sha256", "00", "--json", "--from"], &zip);
    let (code, report) = setup.json(&args);
    assert_eq!(code, Some(2), "{report:#}");
    let sha256 = report["refused"][0]["sha256"].as_str().unwrap().to_string();
    args[2] = OsStr::new(&sha256);
    let (code, report) = setup.json(&args);
    assert_eq!(code, Some(0), "{report:#}");
    assert_eq!(report["tools"][0]["sha256"], sha256.as_str());

    let out = setup.tools(with_path(&["install", "--from"], &text));
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(stderr(&out).contains("notes.zip"), "{out:?}");

    // There is nothing to compare it with.
    let out = setup.tools(["install", "--sha256", "00"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

#[test]
fn update_rules_online_and_from_an_archive() {
    let mut setup = Setup::new();
    setup.fake.set_archive(RULES_REPO, "main", rules_archive());
    let archive = setup.save("hayabusa-rules-main.zip", rules_archive());

    // There is no Hayabusa to update.
    let (code, rules) = setup.json(["update-rules", "--json"]);
    assert_eq!(code, Some(3), "{rules:#}");
    assert_eq!(rules["status"], "skipped");

    setup.tools(["install", "hayabusa"]);
    let (code, rules) = setup.json(["update-rules", "--json"]);
    assert_eq!(code, Some(0), "{rules:#}");
    assert_eq!(rules["status"], "updated");

    setup.unplug();
    let out = setup.tools(with_path(&["update-rules", "--from"], &archive));
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(stdout(&out).contains("SHA-256"), "{out:?}");
    let bin = setup.bin(Tool::Hayabusa, "4.5.2");
    assert!(bin.with_file_name("rules/sigma/new.yml").is_file());

    // Imported rules are not a repository, so this needs GitHub.
    let (code, rules) = setup.json(["update-rules", "--json"]);
    assert_eq!(code, Some(3), "{rules:#}");
    assert_eq!(rules["status"], "failed");

    let not_rules = setup.hayabusa_zip();
    let absent = setup.td.path().join("absent.zip");
    for zip in [&not_rules, &absent] {
        let (code, rules) = setup.json(with_path(&["update-rules", "--json", "--from"], zip));
        assert_eq!(code, Some(2), "{rules:#}");
        assert_eq!(rules["status"], "failed");
        assert!(rules["newest_utc"].is_string(), "{rules:#}");
        assert_eq!(rules["sha256"].is_string(), zip.exists(), "{rules:#}");
    }
}

#[test]
fn capabilities_list_the_tools_commands() {
    let out = Command::from_std(suite::command(env!("CARGO_BIN_EXE_TriageSuite")))
        .args(["capabilities", "--json"])
        .output()
        .unwrap();
    let caps: Value = serde_json::from_slice(&out.stdout).unwrap();
    for command in [
        "tools status",
        "tools install",
        "tools update-rules",
        "tools use",
    ] {
        assert!(
            caps["commands"]
                .as_array()
                .unwrap()
                .contains(&command.into()),
            "{command}: {caps}"
        );
    }
}
