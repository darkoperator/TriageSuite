//! Installing and updating the tools, from GitHub or from zips on disk.

#[cfg(any(unix, test))]
use std::fs;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::identify::file_name;
use crate::platform::{binary_name, parse_build};
use crate::{
    asset_suffix, extract, identify_for, pick_asset, probe_version, rules, Folder, Github,
    Identified, InstalledTool, Platform, RulesOutcome, RulesStatus, Source, Staging, Tool,
    ToolsError,
};

/// Long, because a virus scanner may read all of a new binary before it runs.
const PROBE_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Default)]
pub struct InstallOptions {
    /// The tools to install; empty means both.
    pub tools: Vec<Tool>,
    /// Zips to install from, instead of GitHub.
    pub from: Vec<PathBuf>,
    /// The SHA-256 of each zip in `from`, in the same order; empty to not
    /// check them.
    pub sha256: Vec<String>,
    /// Install a version again that is already there, and replace a damaged
    /// `installed.json`.
    pub force: bool,
    /// The platform to install for.
    pub platform: Platform,
}

/// What [`install`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct InstallReport {
    /// One for each tool that was to be installed.
    pub tools: Vec<ToolOutcome>,
    /// `None` when there was no reason to touch the rules.
    pub rules: Option<RulesOutcome>,
    /// Zips the user gave that cannot be used. Nothing was installed from
    /// them, and they have no outcome in `tools`.
    pub refused: Vec<RefusedZip>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolOutcome {
    pub tool: Tool,
    pub status: OutcomeStatus,
    /// The version that is now current; `None` unless it was installed,
    /// updated or current already.
    pub version: Option<String>,
    /// The version that an update replaced.
    pub previous: Option<String>,
    /// Absolute.
    pub bin: Option<PathBuf>,
    /// Of the release zip, in hex; for a zip the user gave, also when it
    /// failed.
    pub sha256: Option<String>,
    /// Why it was not installed.
    pub message: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeStatus {
    /// New, or the same version again.
    Installed,
    /// In place of another version.
    Updated,
    /// The latest version was there already; nothing was changed.
    Current,
    /// There is no release for the platform.
    Unavailable,
    /// What was installed before, if anything, is still current.
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RefusedZip {
    pub file: String,
    /// `None` when it could not be read.
    pub sha256: Option<String>,
    pub message: String,
}

/// What [`install`] is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// Asking GitHub for the latest release.
    Checking {
        tool: Tool,
    },
    /// Bytes so far and in all.
    Downloading {
        tool: Tool,
        done: u64,
        total: u64,
    },
    /// Unpacking the release and trying it.
    Unpacking {
        tool: Tool,
    },
    UpdatingRules,
}

/// Installs the latest release of the tools from GitHub, or the zips in
/// `opts.from` without using the network. Each tool is on its own: one that
/// fails keeps the version it had and does not stop the other.
pub fn install(
    folder: &Folder,
    gh: Option<&Github>,
    opts: &InstallOptions,
    progress: &mut dyn FnMut(Progress),
) -> InstallReport {
    if opts.from.is_empty() {
        install_online(folder, gh, opts, progress)
    } else {
        install_zips(folder, opts, progress)
    }
}

/// The tools to install, each once.
fn selected(opts: &InstallOptions) -> impl Iterator<Item = Tool> + '_ {
    [Tool::Hayabusa, Tool::Takajo]
        .into_iter()
        .filter(|tool| opts.tools.is_empty() || opts.tools.contains(tool))
}

fn install_online(
    folder: &Folder,
    gh: Option<&Github>,
    opts: &InstallOptions,
    progress: &mut dyn FnMut(Progress),
) -> InstallReport {
    let mut report = InstallReport::default();
    for tool in selected(opts) {
        let result = match gh {
            _ if !opts.sha256.is_empty() => Err(ToolsError::NotRecognised(
                "a SHA-256 can only be given for a zip (--from)".to_string(),
            )),
            None => Err(ToolsError::Network(
                "no connection to it was set up".to_string(),
            )),
            Some(gh) => or_undo(folder, || install_latest(folder, gh, tool, opts, progress)),
        };
        report.tools.push(outcome(tool, result));
    }
    let new_hayabusa = report.tools.iter().any(|t| {
        t.tool == Tool::Hayabusa
            && matches!(t.status, OutcomeStatus::Installed | OutcomeStatus::Updated)
    });
    if let Some(gh) = gh.filter(|_| new_hayabusa) {
        progress(Progress::UpdatingRules);
        report.rules = Some(rules::update_online(folder, gh));
    }
    report
}

fn install_latest(
    folder: &Folder,
    gh: &Github,
    tool: Tool,
    opts: &InstallOptions,
    progress: &mut dyn FnMut(Progress),
) -> Result<ToolOutcome, ToolsError> {
    let no_asset = || ToolsError::NoAsset {
        tool,
        platform: opts.platform,
    };
    asset_suffix(tool, opts.platform).ok_or_else(no_asset)?;
    progress(Progress::Checking { tool });
    let mut release = gh.latest(tool.repo())?;
    let names: Vec<String> = release.assets.iter().map(|a| a.name.clone()).collect();
    let picked = pick_asset(tool, opts.platform, &names).ok_or_else(no_asset)?;
    release.assets.retain(|asset| asset.name == picked);
    let asset = release.assets.pop().ok_or_else(no_asset)?;
    // Not the tag's version: it is the name in the zip that has to match.
    let (_, version, suffix) = picked
        .strip_suffix(".zip")
        .and_then(parse_build)
        .ok_or_else(no_asset)?;

    // Only now, because taking the lock creates the folder.
    let _lock = folder.lock()?;
    if !opts.force {
        if let Some(current) = folder.installed()?.tools.remove(tool.key()) {
            let bin = folder.dir().join(&current.bin);
            if current.version == version && bin.is_file() {
                return Ok(ToolOutcome {
                    version: Some(current.version),
                    bin: Some(bin),
                    sha256: Some(current.sha256),
                    ..blank(tool, OutcomeStatus::Current)
                });
            }
        }
    }
    // A staging folder too, so that a download that is killed gets cleared.
    let download = folder.stage(tool)?;
    let zip = download.dir().join(picked);
    let sha256 = gh.download(&asset, &zip, &mut |done, total| {
        progress(Progress::Downloading { tool, done, total })
    })?;
    let build = Build {
        tool,
        version: version.to_string(),
        suffix: suffix.to_string(),
    };
    if identify_for(&zip, opts.platform)? != build.identified() {
        return Err(ToolsError::NotRecognised(format!(
            "{picked} does not hold the release it is named after"
        )));
    }
    let source = Source::Github { url: asset.url };
    unpack(folder, &zip, build, (source, sha256), opts.force, progress)
}

/// A release zip on disk that can be installed.
struct Package {
    zip: PathBuf,
    build: Build,
    sha256: String,
}

fn install_zips(
    folder: &Folder,
    opts: &InstallOptions,
    progress: &mut dyn FnMut(Progress),
) -> InstallReport {
    let mut report = InstallReport::default();
    let mut packages: Vec<Package> = Vec::new();
    let mut rules_zip = None;
    // Every zip is looked at before anything is written.
    for (i, zip) in opts.from.iter().enumerate() {
        let hashed = hash(zip, None);
        let sha256 = hashed.as_ref().ok().cloned();
        let checked = hashed.and_then(|sha256| {
            check_sha256(zip, &sha256, i, opts)?;
            match identify_for(zip, opts.platform)? {
                Identified::RulesArchive { .. } if rules_zip.is_some() => {
                    Err(second(zip, "hayabusa-rules archive"))
                }
                Identified::RulesArchive { .. } => {
                    rules_zip = Some((zip, sha256));
                    Ok(None)
                }
                Identified::Release {
                    tool,
                    version,
                    suffix,
                } => {
                    let build = Build {
                        tool,
                        version,
                        suffix,
                    };
                    if !selected(opts).any(|t| t == tool) {
                        return Err(ToolsError::NotRecognised(format!(
                            "{} is a {} release, which was not asked for",
                            file_name(zip),
                            tool.key()
                        )));
                    }
                    if packages.iter().any(|p| p.build.tool == tool) {
                        return Err(second(zip, &format!("{} release", tool.key())));
                    }
                    Ok(Some(Package {
                        zip: zip.clone(),
                        build,
                        sha256,
                    }))
                }
            }
        });
        match checked {
            Ok(package) => packages.extend(package),
            Err(e) => report.refused.push(RefusedZip {
                file: file_name(zip),
                sha256,
                message: e.to_string(),
            }),
        }
    }

    for tool in selected(opts) {
        let result = match packages.iter().position(|p| p.build.tool == tool) {
            Some(i) => {
                let package = packages.swap_remove(i);
                let sha256 = package.sha256.clone();
                let result = or_undo(folder, || {
                    install_package(folder, package, opts.force, progress)
                });
                // Also when it failed, to tell which zip it was.
                report.tools.push(ToolOutcome {
                    sha256: Some(sha256),
                    ..outcome(tool, result)
                });
                continue;
            }
            None if opts.tools.is_empty() => continue,
            None => Err(ToolsError::NotRecognised(format!(
                "none of the zips given can be used for {}",
                tool.key()
            ))),
        };
        report.tools.push(outcome(tool, result));
    }
    if let Some((zip, sha256)) = rules_zip {
        progress(Progress::UpdatingRules);
        report.rules = Some(import_rules(folder, zip, &sha256, rules::import_archive));
    }
    report
}

/// Hands `import` a copy of the rules archive `zip`, whose hash was `sha256`
/// when it was checked.
fn import_rules(
    folder: &Folder,
    zip: &Path,
    sha256: &str,
    import: impl FnOnce(&Folder, &Path) -> Result<RulesOutcome, ToolsError>,
) -> RulesOutcome {
    let missing = folder.missing();
    let copy_and_import = || {
        let lock = folder.lock()?;
        let (_copied, copy) = verified_copy(folder, Tool::Hayabusa, zip, sha256)?;
        // The importer takes it itself.
        drop(lock);
        import(folder, &copy)
    };
    let outcome = RulesOutcome {
        sha256: Some(sha256.to_string()),
        ..copy_and_import().unwrap_or_else(|e| rules::failed(folder, &e))
    };
    if outcome.status != RulesStatus::Updated {
        folder.remove_new(&missing);
    }
    outcome
}

/// Does `work`, and when it fails removes the folders and the lock file that
/// were not there before.
fn or_undo<T>(
    folder: &Folder,
    work: impl FnOnce() -> Result<T, ToolsError>,
) -> Result<T, ToolsError> {
    let missing = folder.missing();
    let result = work();
    if result.is_err() {
        folder.remove_new(&missing);
    }
    result
}

/// Copies `zip` into the tools folder, for as long as the `Staging` is kept,
/// and checks that it still has the hash it had when it was looked at. It may
/// be on a share or a stick, and what is used has to be what was checked.
fn verified_copy(
    folder: &Folder,
    tool: Tool,
    zip: &Path,
    sha256: &str,
) -> Result<(Staging, PathBuf), ToolsError> {
    let staging = folder.stage(tool)?;
    let copy = staging.dir().join(file_name(zip));
    if hash(zip, Some(&copy))? != sha256 {
        return Err(ToolsError::NotRecognised(format!(
            "{} changed after it was checked; nothing from it was used",
            file_name(zip)
        )));
    }
    Ok((staging, copy))
}

/// Compares the hash of the `i`th zip with the one the user gave, if any.
fn check_sha256(
    zip: &Path,
    actual: &str,
    i: usize,
    opts: &InstallOptions,
) -> Result<(), ToolsError> {
    if opts.sha256.is_empty() {
        return Ok(());
    }
    // One missing in the middle would check the rest against the wrong zip.
    if opts.sha256.len() != opts.from.len() {
        return Err(ToolsError::NotRecognised(format!(
            "{}: give one SHA-256 for each zip or none ({} given for {} zips)",
            file_name(zip),
            opts.sha256.len(),
            opts.from.len()
        )));
    }
    let given = opts.sha256[i].trim().to_ascii_lowercase();
    if given.strip_prefix("sha256:").unwrap_or(&given) == actual {
        Ok(())
    } else {
        Err(ToolsError::Sha256Mismatch {
            file: file_name(zip),
        })
    }
}

fn second(zip: &Path, what: &str) -> ToolsError {
    ToolsError::NotRecognised(format!(
        "{} is a second {what}; give only one",
        file_name(zip)
    ))
}

fn install_package(
    folder: &Folder,
    package: Package,
    force: bool,
    progress: &mut dyn FnMut(Progress),
) -> Result<ToolOutcome, ToolsError> {
    let Package { zip, build, sha256 } = package;
    let _lock = folder.lock()?;
    let (_copied, copy) = verified_copy(folder, build.tool, &zip, &sha256)?;
    let source = Source::Zip {
        file_name: file_name(&zip),
    };
    unpack(folder, &copy, build, (source, sha256), force, progress)
}

/// One build of a tool.
struct Build {
    tool: Tool,
    version: String,
    suffix: String,
}

impl Build {
    fn identified(&self) -> Identified {
        Identified::Release {
            tool: self.tool,
            version: self.version.clone(),
            suffix: self.suffix.clone(),
        }
    }
}

/// Unpacks `zip`, which holds `build`, tries its binary and makes it the
/// current version. With `force`, also when the record of what is installed
/// is damaged. The caller holds the folder's lock.
fn unpack(
    folder: &Folder,
    zip: &Path,
    build: Build,
    (source, sha256): (Source, String),
    force: bool,
    progress: &mut dyn FnMut(Progress),
) -> Result<ToolOutcome, ToolsError> {
    let Build {
        tool,
        version,
        suffix,
    } = build;
    progress(Progress::Unpacking { tool });
    let staging = folder.stage(tool)?.repairing(force);
    extract(zip, staging.dir(), None)?;
    let binary = binary_name(tool, &version, &suffix);
    let staged = staging.dir().join(&binary);
    #[cfg(unix)]
    make_executable(&staged).map_err(ToolsError::io(&staged))?;
    probe_version(&staged, PROBE_TIMEOUT, &|| false)?;

    let replaced = folder
        .installed_or_repair(force)?
        .tools
        .remove(tool.key())
        .map(|current| current.version)
        .filter(|current| *current != version);
    let bin: PathBuf = [tool.key(), &version, &binary].iter().collect();
    let record = InstalledTool {
        version: version.clone(),
        bin: bin.clone(),
        asset: format!("{}-{version}-{suffix}.zip", tool.key()),
        source,
        sha256: sha256.clone(),
        installed_utc: triage_core::timestamp::now_utc_iso8601(),
        previous: None,
    };
    staging.commit(&version, record)?;
    let status = match replaced {
        Some(_) => OutcomeStatus::Updated,
        None => OutcomeStatus::Installed,
    };
    Ok(ToolOutcome {
        version: Some(version),
        previous: replaced,
        bin: Some(folder.dir().join(bin)),
        sha256: Some(sha256),
        ..blank(tool, status)
    })
}

/// Lets everyone run the file, which a zip made on Windows does not record.
#[cfg(unix)]
fn make_executable(bin: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(bin)?.permissions().mode();
    fs::set_permissions(bin, fs::Permissions::from_mode(mode | 0o755))
}

/// The SHA-256 of a file in lower-case hex.
pub fn sha256_of(file: &Path) -> Result<String, ToolsError> {
    hash(file, None)
}

/// The SHA-256 of `from` in lower-case hex, copying it to the new file `to`
/// on the way when there is one.
pub(crate) fn hash(from: &Path, to: Option<&Path>) -> Result<String, ToolsError> {
    let mut file = File::open(from).map_err(ToolsError::io(from))?;
    let mut copy = match to {
        Some(to) => Some((File::create_new(to).map_err(ToolsError::io(to))?, to)),
        None => None,
    };
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let read = match file.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(ToolsError::io(from)(e)),
        };
        hasher.update(&buffer[..read]);
        if let Some((copy, to)) = &mut copy {
            copy.write_all(&buffer[..read])
                .map_err(ToolsError::io(*to))?;
        }
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn outcome(tool: Tool, result: Result<ToolOutcome, ToolsError>) -> ToolOutcome {
    result.unwrap_or_else(|e| {
        let status = match e {
            ToolsError::NoAsset { .. } => OutcomeStatus::Unavailable,
            _ => OutcomeStatus::Failed,
        };
        ToolOutcome {
            message: Some(e.to_string()),
            ..blank(tool, status)
        }
    })
}

fn blank(tool: Tool, status: OutcomeStatus) -> ToolOutcome {
    ToolOutcome {
        tool,
        status,
        version: None,
        previous: None,
        bin: None,
        sha256: None,
        message: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Arch, Os};
    use std::io::Cursor;
    use tempfile::TempDir;
    use triage_testkit::fake_github::{release_zip, FakeGithub, Fault};
    use zip::write::SimpleFileOptions;

    /// Every host can run its binaries: they are built for the host, and
    /// their `.exe` means nothing outside Windows.
    const WINDOWS: Platform = Platform {
        os: Os::Windows,
        arch: Arch::X86_64,
    };
    const BOTH: [Tool; 2] = [Tool::Hayabusa, Tool::Takajo];

    struct Setup {
        _tmp: TempDir,
        /// Where the zips are that the user brings.
        zips: PathBuf,
        folder: Folder,
        fake: FakeGithub,
        gh: Github,
    }

    impl Setup {
        /// GitHub has a release of both tools; nothing is installed.
        fn new() -> Setup {
            let tmp = tempfile::tempdir().unwrap();
            let zips = tmp.path().join("zips");
            fs::create_dir(&zips).unwrap();
            let fake = FakeGithub::start();
            let setup = Setup {
                zips,
                folder: Folder::open(tmp.path().join("Ana María").join("tools")).unwrap(),
                gh: Github::new(fake.base_url(), None),
                fake,
                _tmp: tmp,
            };
            setup.release(Tool::Hayabusa, "4.5.2", "win-x64");
            setup.release(Tool::Takajo, "2.17.0", "win-x64");
            setup
        }

        fn release(&self, tool: Tool, version: &str, suffix: &str) {
            self.release_zip(
                tool,
                version,
                suffix,
                release_zip(tool.key(), version, suffix),
            );
        }

        fn release_zip(&self, tool: Tool, version: &str, suffix: &str, zip: Vec<u8>) {
            let name = format!("{}-{version}-{suffix}.zip", tool.key());
            self.fake
                .set_release(tool.repo(), &format!("v{version}"), vec![(name, zip)]);
        }

        fn online(&self, opts: &InstallOptions) -> InstallReport {
            install(&self.folder, Some(&self.gh), opts, &mut |_| {})
        }

        fn offline(&self, opts: &InstallOptions) -> InstallReport {
            install(&self.folder, None, opts, &mut |_| {})
        }

        fn save(&self, name: &str, zip: &[u8]) -> PathBuf {
            let path = self.zips.join(name);
            fs::write(&path, zip).unwrap();
            path
        }

        fn installed(&self, tool: Tool) -> InstalledTool {
            self.folder.installed().unwrap().tools[tool.key()].clone()
        }

        /// Every file and folder in the tools folder, with its contents.
        fn snapshot(&self) -> Vec<(PathBuf, Vec<u8>)> {
            let mut found = Vec::new();
            let mut pending = vec![self.folder.dir().to_path_buf()];
            while let Some(dir) = pending.pop() {
                for entry in fs::read_dir(dir).into_iter().flatten() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        pending.push(path.clone());
                        found.push((path, Vec::new()));
                    } else {
                        let contents = fs::read(&path).unwrap();
                        found.push((path, contents));
                    }
                }
            }
            found.sort();
            found
        }

        /// The version folders of `tool`, and anything left behind in there.
        fn versions(&self, tool: Tool) -> Vec<String> {
            let mut names: Vec<String> = fs::read_dir(self.folder.dir().join(tool.key()))
                .into_iter()
                .flatten()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        }
    }

    fn windows() -> InstallOptions {
        InstallOptions {
            platform: WINDOWS,
            ..InstallOptions::default()
        }
    }

    fn from(zips: &[&PathBuf]) -> InstallOptions {
        InstallOptions {
            from: zips.iter().map(|zip| zip.to_path_buf()).collect(),
            ..windows()
        }
    }

    fn statuses(report: &InstallReport) -> Vec<(Tool, OutcomeStatus)> {
        report.tools.iter().map(|t| (t.tool, t.status)).collect()
    }

    fn sha256(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }

    /// A Hayabusa release whose binary no system can start.
    fn broken_hayabusa(version: &str) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for name in [
            &format!("hayabusa-{version}-win-x64.exe")[..],
            "rules/a.yml",
        ] {
            let options = SimpleFileOptions::default().unix_permissions(0o644);
            zip.start_file(name, options).unwrap();
            zip.write_all(b"\0not a program").unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn online_install_installs_both_and_records_them() {
        let setup = Setup::new();
        let mut seen = Vec::new();
        let report = install(&setup.folder, Some(&setup.gh), &windows(), &mut |p| {
            seen.push(p)
        });
        assert_eq!(
            statuses(&report),
            BOTH.map(|tool| (tool, OutcomeStatus::Installed)),
            "{report:#?}"
        );
        let rules = report
            .rules
            .as_ref()
            .expect("a new Hayabusa needs its rules");
        assert_eq!(rules.status, RulesStatus::Updated, "{rules:?}");
        assert_eq!(report.refused, []);

        for (outcome, version) in report.tools.iter().zip(["4.5.2", "2.17.0"]) {
            let tool = outcome.tool;
            let key = tool.key();
            let binary = format!("{key}-{version}-win-x64.exe");
            let zip = sha256(&release_zip(key, version, "win-x64"));
            assert_eq!(outcome.version.as_deref(), Some(version));
            assert_eq!(outcome.previous, None);
            assert_eq!(outcome.message, None);
            assert_eq!(outcome.sha256.as_ref(), Some(&zip));
            let bin = outcome.bin.as_ref().unwrap();
            assert_eq!(
                bin,
                &setup.folder.dir().join(key).join(version).join(&binary)
            );
            assert!(bin.is_absolute() && bin.is_file());

            let record = setup.installed(tool);
            assert_eq!(record.version, version);
            assert_eq!(&setup.folder.dir().join(&record.bin), bin);
            assert!(record.bin.is_relative());
            assert_eq!(record.asset, format!("{key}-{version}-win-x64.zip"));
            assert_eq!(record.sha256, zip);
            assert!(
                matches!(&record.source, Source::Github { url } if url.starts_with(&setup.fake.files_url())),
                "{record:?}"
            );
            assert!(record.installed_utc.ends_with('Z'), "{record:?}");
            assert_eq!(setup.versions(tool), [version]);

            assert!(seen.contains(&Progress::Checking { tool }));
            assert!(seen.contains(&Progress::Unpacking { tool }));
            assert!(seen.iter().any(
                |p| matches!(p, Progress::Downloading { tool: t, done, total } if *t == tool && done == total)
            ));
        }
    }

    #[test]
    fn a_report_is_json_with_plain_words() {
        let setup = Setup::new();
        let bad = setup.save("notes.zip", b"text");
        let report = serde_json::to_value(setup.offline(&InstallOptions {
            tools: vec![Tool::Takajo],
            ..from(&[&bad])
        }))
        .unwrap();
        assert_eq!(report["tools"][0]["tool"], "takajo");
        assert_eq!(report["tools"][0]["status"], "failed");
        assert_eq!(report["refused"][0]["file"], "notes.zip");
        assert!(report["rules"].is_null());
    }

    #[test]
    fn only_the_tools_asked_for_are_installed() {
        let setup = Setup::new();
        let report = setup.online(&InstallOptions {
            tools: vec![Tool::Takajo, Tool::Takajo],
            ..windows()
        });
        assert_eq!(
            statuses(&report),
            [(Tool::Takajo, OutcomeStatus::Installed)]
        );
        assert_eq!(report.rules, None);
        assert_eq!(setup.versions(Tool::Hayabusa), Vec::<String>::new());
    }

    #[test]
    fn a_second_install_reports_current_and_changes_nothing() {
        let setup = Setup::new();
        let first = setup.online(&windows());
        let before = setup.snapshot();
        let requests = setup.fake.requests().len();

        let second = setup.online(&windows());
        assert_eq!(
            statuses(&second),
            BOTH.map(|tool| (tool, OutcomeStatus::Current)),
            "{second:#?}"
        );
        for (first, second) in first.tools.iter().zip(&second.tools) {
            assert_eq!(first.version, second.version);
            assert_eq!(first.bin, second.bin);
            assert_eq!(first.sha256, second.sha256);
        }
        assert_eq!(second.rules, None);
        assert!(setup.snapshot() == before);
        // Only the two questions what the latest release is.
        assert_eq!(setup.fake.requests().len(), requests + 2);
    }

    #[test]
    fn a_current_version_without_its_binary_is_installed_again() {
        let setup = Setup::new();
        let first = setup.online(&windows());
        let bin = first.tools[0].bin.clone().unwrap();
        fs::remove_file(&bin).unwrap();
        let second = setup.online(&windows());
        assert_eq!(
            statuses(&second),
            [
                (Tool::Hayabusa, OutcomeStatus::Installed),
                (Tool::Takajo, OutcomeStatus::Current)
            ]
        );
        assert!(bin.is_file());
    }

    #[test]
    fn force_reinstalls() {
        let setup = Setup::new();
        let first = setup.online(&windows());
        let dir = first.tools[0].bin.as_ref().unwrap().parent().unwrap();
        fs::write(dir.join("damage"), "").unwrap();

        let forced = setup.online(&InstallOptions {
            force: true,
            ..windows()
        });
        assert_eq!(
            statuses(&forced),
            BOTH.map(|tool| (tool, OutcomeStatus::Installed)),
            "{forced:#?}"
        );
        assert_eq!(forced.tools[0].previous, None);
        assert!(!dir.join("damage").exists());
        assert_eq!(setup.versions(Tool::Hayabusa), ["4.5.2"]);
    }

    #[test]
    fn an_update_keeps_the_previous_version() {
        let setup = Setup::new();
        setup.release(Tool::Hayabusa, "4.5.1", "win-x64");
        setup.online(&windows());
        setup.release(Tool::Hayabusa, "4.5.2", "win-x64");
        let report = setup.online(&windows());
        assert_eq!(
            statuses(&report),
            [
                (Tool::Hayabusa, OutcomeStatus::Updated),
                (Tool::Takajo, OutcomeStatus::Current)
            ],
            "{report:#?}"
        );
        assert_eq!(report.tools[0].version.as_deref(), Some("4.5.2"));
        assert_eq!(report.tools[0].previous.as_deref(), Some("4.5.1"));
        assert_eq!(setup.versions(Tool::Hayabusa), ["4.5.1", "4.5.2"]);
        let record = setup.installed(Tool::Hayabusa);
        assert_eq!(record.version, "4.5.2");
        assert_eq!(record.previous.as_deref(), Some("4.5.1"));
    }

    #[test]
    fn a_binary_that_does_not_start_leaves_the_previous_version_current() {
        let setup = Setup::new();
        setup.online(&windows());
        let before = setup.snapshot();
        setup.release_zip(Tool::Hayabusa, "4.6.0", "win-x64", broken_hayabusa("4.6.0"));

        let report = setup.online(&windows());
        let hayabusa = &report.tools[0];
        assert_eq!(hayabusa.status, OutcomeStatus::Failed, "{report:#?}");
        let message = hayabusa.message.as_deref().unwrap();
        assert!(message.contains("hayabusa-4.6.0-win-x64.exe"), "{message}");
        assert_eq!((&hayabusa.version, &hayabusa.bin), (&None, &None));
        assert_eq!(report.rules, None);
        assert!(setup.snapshot() == before, "nothing may be left behind");
        let current = setup.folder.dir().join(setup.installed(Tool::Hayabusa).bin);
        probe_version(&current, PROBE_TIMEOUT, &|| false).unwrap();
    }

    #[test]
    fn a_failed_download_leaves_the_previous_version_current() {
        let setup = Setup::new();
        setup.online(&windows());
        let before = setup.snapshot();
        setup.release(Tool::Hayabusa, "4.6.0", "win-x64");
        for (fault, expected) in [
            (Fault::DropMidBody, "cannot reach GitHub"),
            (Fault::WrongDigest, "does not match"),
            (Fault::NoDigest, "no SHA-256"),
        ] {
            setup.fake.set_fault(Some(fault));
            let report = setup.online(&windows());
            assert_eq!(report.tools[0].status, OutcomeStatus::Failed, "{report:#?}");
            let message = report.tools[0].message.as_deref().unwrap();
            assert!(message.contains(expected), "{fault:?}: {message}");
            assert!(setup.snapshot() == before, "{fault:?}");
        }
        setup.fake.set_fault(None);
        assert_eq!(
            setup.online(&windows()).tools[0].status,
            OutcomeStatus::Updated
        );
    }

    #[test]
    fn only_a_forced_install_replaces_a_damaged_record() {
        let setup = Setup::new();
        setup.online(&windows());
        let record = setup.folder.dir().join("installed.json");
        fs::write(&record, "{\"tools\":").unwrap();
        let damaged = setup.snapshot();
        setup.release(Tool::Hayabusa, "4.6.0", "win-x64");
        setup.release(Tool::Takajo, "2.18.0", "win-x64");

        let report = setup.online(&windows());
        for outcome in &report.tools {
            assert_eq!(outcome.status, OutcomeStatus::Failed);
            let message = outcome.message.as_deref().unwrap();
            assert!(message.contains(record.to_str().unwrap()), "{message}");
            assert!(message.contains("tools install --force"), "{message}");
        }
        assert!(setup.snapshot() == damaged);

        let report = setup.online(&InstallOptions {
            force: true,
            ..windows()
        });
        assert_eq!(
            statuses(&report),
            BOTH.map(|tool| (tool, OutcomeStatus::Installed)),
            "{report:#?}"
        );
        // Nobody knows any more what the folders there are, so they stay.
        for (tool, old, new) in [
            (Tool::Hayabusa, "4.5.2", "4.6.0"),
            (Tool::Takajo, "2.17.0", "2.18.0"),
        ] {
            assert_eq!(setup.installed(tool).version, new);
            assert_eq!(setup.versions(tool), [old, new]);
        }
    }

    #[test]
    fn a_forced_install_from_zips_replaces_a_damaged_record() {
        let setup = Setup::new();
        fs::create_dir_all(setup.folder.dir()).unwrap();
        fs::write(setup.folder.dir().join("installed.json"), "").unwrap();
        let zip = setup.save("h.zip", &release_zip("hayabusa", "4.5.2", "win-x64"));
        let report = setup.offline(&from(&[&zip]));
        assert_eq!(report.tools[0].status, OutcomeStatus::Failed);
        // Nothing but this hash says which zip it was that failed.
        assert_eq!(report.tools[0].sha256, Some(sha256_of(&zip).unwrap()));

        let report = setup.offline(&InstallOptions {
            force: true,
            ..from(&[&zip])
        });
        assert_eq!(report.tools[0].status, OutcomeStatus::Installed);
        assert_eq!(setup.installed(Tool::Hayabusa).version, "4.5.2");
    }

    #[test]
    fn a_failed_first_install_leaves_nothing_new() {
        for fault in [Fault::NoDownloads, Fault::DropMidBody, Fault::WrongDigest] {
            let setup = Setup::new();
            setup.fake.set_fault(Some(fault));
            let report = setup.online(&windows());
            assert_eq!(
                statuses(&report),
                BOTH.map(|tool| (tool, OutcomeStatus::Failed)),
                "{fault:?}"
            );
            // Its parent was not there either.
            let parent = setup.folder.dir().parent().unwrap();
            assert!(!parent.exists(), "{fault:?}: {:?}", setup.snapshot());
        }
    }

    #[test]
    fn a_failure_removes_only_what_it_added() {
        let setup = Setup::new();
        fs::create_dir_all(setup.folder.dir().join("takajo")).unwrap();
        let before = setup.snapshot();
        setup.fake.set_fault(Some(Fault::NoDownloads));
        setup.online(&windows());
        assert!(setup.snapshot() == before);

        // One tool fails for the first time, beside one that is installed.
        setup.fake.set_fault(None);
        setup.release_zip(Tool::Hayabusa, "4.5.2", "win-x64", broken_hayabusa("4.5.2"));
        let report = setup.online(&windows());
        assert_eq!(
            statuses(&report),
            [
                (Tool::Hayabusa, OutcomeStatus::Failed),
                (Tool::Takajo, OutcomeStatus::Installed)
            ]
        );
        assert!(!setup.folder.dir().join("hayabusa").exists());
        assert!(report.tools[1].bin.as_ref().unwrap().is_file());
    }

    #[test]
    fn a_download_that_holds_another_release_is_refused() {
        let setup = Setup::new();
        let other = release_zip("hayabusa", "4.5.1", "win-x64");
        setup.release_zip(Tool::Hayabusa, "4.5.2", "win-x64", other);
        let report = setup.online(&windows());
        assert_eq!(
            statuses(&report),
            [
                (Tool::Hayabusa, OutcomeStatus::Failed),
                (Tool::Takajo, OutcomeStatus::Installed)
            ]
        );
        assert_eq!(setup.versions(Tool::Hayabusa), Vec::<String>::new());
    }

    #[test]
    fn a_renamed_offline_zip_is_identified_by_its_contents() {
        let setup = Setup::new();
        let hayabusa = release_zip("hayabusa", "4.5.2", "win-x64");
        let zips = [
            setup.save("hayabusa-4.5.2-win-x64 (1).zip", &hayabusa),
            setup.save("tool.zip", &release_zip("takajo", "2.17.0", "win-x64")),
        ];
        let report = setup.offline(&from(&[&zips[0], &zips[1]]));
        assert_eq!(
            statuses(&report),
            BOTH.map(|tool| (tool, OutcomeStatus::Installed)),
            "{report:#?}"
        );
        assert_eq!(report.refused, []);
        assert_eq!(report.rules, None, "offline, the zip's own rules stay");
        assert_eq!(report.tools[0].version.as_deref(), Some("4.5.2"));
        assert_eq!(report.tools[0].sha256, Some(sha256(&hayabusa)));
        assert!(report.tools[0].bin.as_ref().unwrap().is_file());

        let record = setup.installed(Tool::Hayabusa);
        let file_name = "hayabusa-4.5.2-win-x64 (1).zip".to_string();
        assert_eq!(record.source, Source::Zip { file_name });
        assert_eq!(record.asset, "hayabusa-4.5.2-win-x64.zip");
        assert_eq!(fs::read(&zips[0]).unwrap(), hayabusa, "the zip stays");
        assert!(setup.fake.requests().is_empty());
    }

    #[test]
    fn a_zip_for_another_platform_is_refused_with_the_reason() {
        let setup = Setup::new();
        let mac = setup.save("h.zip", &release_zip("hayabusa", "4.5.2", "mac-x64"));
        let takajo = setup.save("t.zip", &release_zip("takajo", "2.17.0", "win-x64"));
        let report = setup.offline(&from(&[&mac]));
        assert_eq!(report.tools, []);
        assert_eq!(report.refused.len(), 1);
        assert_eq!(report.refused[0].file, "h.zip");
        assert_eq!(
            report.refused[0].message,
            "h.zip is for another platform; this one needs win-x64"
        );
        assert!(!setup.folder.dir().exists(), "nothing may be written");

        // One bad zip does not keep the others out.
        let report = setup.offline(&from(&[&mac, &takajo]));
        assert_eq!(
            statuses(&report),
            [(Tool::Takajo, OutcomeStatus::Installed)]
        );
        assert_eq!(report.refused.len(), 1);

        // A platform that has no Takajo at all.
        let report = setup.offline(&InstallOptions {
            platform: Platform {
                os: Os::Linux,
                arch: Arch::Aarch64,
            },
            ..from(&[&takajo])
        });
        assert_eq!(report.tools, []);
        assert!(
            report.refused[0].message.contains("no release for Linux"),
            "{report:#?}"
        );
    }

    #[test]
    fn a_zip_that_was_not_asked_for_or_is_not_usable_is_refused() {
        let setup = Setup::new();
        let hayabusa = setup.save("a.zip", &release_zip("hayabusa", "4.5.2", "win-x64"));
        let older = setup.save("b.zip", &release_zip("hayabusa", "4.5.1", "win-x64"));
        let page = setup.save("c.zip", b"<html>");
        let absent = setup.zips.join("d.zip");
        let report = setup.offline(&InstallOptions {
            tools: vec![Tool::Takajo],
            ..from(&[&hayabusa])
        });
        assert_eq!(statuses(&report), [(Tool::Takajo, OutcomeStatus::Failed)]);
        assert!(report.refused[0].message.contains("hayabusa"));
        assert!(!setup.folder.dir().exists());

        let report = setup.offline(&from(&[&hayabusa, &older, &page, &absent]));
        assert_eq!(
            statuses(&report),
            [(Tool::Hayabusa, OutcomeStatus::Installed)]
        );
        assert_eq!(report.tools[0].version.as_deref(), Some("4.5.2"));
        let refused: Vec<_> = report
            .refused
            .iter()
            .map(|r| (r.file.as_str(), r.sha256.is_some()))
            .collect();
        assert_eq!(
            refused,
            [("b.zip", true), ("c.zip", true), ("d.zip", false)]
        );
    }

    #[test]
    fn sha256_given_for_an_offline_zip_is_enforced() {
        let setup = Setup::new();
        let contents = [
            release_zip("hayabusa", "4.5.2", "win-x64"),
            release_zip("takajo", "2.17.0", "win-x64"),
        ];
        let zips = [
            setup.save("h.zip", &contents[0]),
            setup.save("t.zip", &contents[1]),
        ];
        let with = |sha256: &[String]| InstallOptions {
            sha256: sha256.to_vec(),
            ..from(&[&zips[0], &zips[1]])
        };
        let right = [sha256(&contents[0]), sha256(&contents[1])];

        // In the wrong order, and one short.
        let swapped = [right[1].clone(), right[0].clone()];
        for given in [&swapped[..], &right[..1]] {
            let report = setup.offline(&with(given));
            assert_eq!(report.tools, []);
            assert_eq!(report.refused.len(), 2, "{report:#?}");
            assert!(report.refused[0].message.contains("SHA-256"));
            assert!(!setup.folder.dir().exists(), "nothing may be written");
        }

        // As other programs and GitHub's release page write it.
        let given = [right[0].to_uppercase(), format!("sha256:{}", right[1])];
        let report = setup.offline(&with(&given));
        assert_eq!(
            statuses(&report),
            BOTH.map(|tool| (tool, OutcomeStatus::Installed)),
            "{report:#?}"
        );
    }

    #[test]
    fn sha256_without_a_zip_is_not_ignored() {
        let setup = Setup::new();
        let report = setup.online(&InstallOptions {
            sha256: vec!["ab".repeat(32)],
            ..windows()
        });
        assert_eq!(
            statuses(&report),
            BOTH.map(|tool| (tool, OutcomeStatus::Failed))
        );
        assert!(setup.fake.requests().is_empty());
    }

    fn rules_archive(rule: &[u8]) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        zip.start_file(
            "hayabusa-rules-main/sigma/a.yml",
            SimpleFileOptions::default(),
        )
        .unwrap();
        zip.write_all(rule).unwrap();
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn a_rules_archive_replaced_after_its_check_is_not_imported() {
        let setup = Setup::new();
        let checked = rules_archive(b"checked");
        let zip = setup.save("rules.zip", &checked);
        let opts = InstallOptions {
            sha256: vec![sha256(&checked)],
            ..from(&[&zip])
        };
        let report = install(&setup.folder, None, &opts, &mut |p| {
            if p == Progress::UpdatingRules {
                fs::write(&zip, rules_archive(b"swapped")).unwrap();
            }
        });
        let rules = report.rules.unwrap();
        assert_eq!(rules.status, RulesStatus::Failed, "{rules:?}");
        assert!(rules.message.unwrap().contains("rules.zip changed"));
        assert!(!setup.folder.dir().exists());
    }

    #[test]
    fn the_rules_importer_gets_the_verified_copy() {
        let setup = Setup::new();
        let checked = rules_archive(b"checked");
        let zip = setup.save("rules.zip", &checked);
        let mut given = None;
        let outcome = import_rules(&setup.folder, &zip, &sha256(&checked), |folder, copy| {
            fs::write(&zip, rules_archive(b"swapped")).unwrap();
            assert!(fs::read(copy).unwrap() == checked);
            assert!(copy.starts_with(setup.folder.dir()));
            // Free for the importer to take.
            folder.lock()?;
            given = Some(copy.to_path_buf());
            Ok(RulesOutcome {
                status: RulesStatus::Updated,
                newest_utc: None,
                sha256: None,
                message: None,
            })
        });
        assert_eq!(outcome.status, RulesStatus::Updated);
        assert_eq!(outcome.sha256, Some(sha256(&checked)));
        assert!(!given.expect("called").exists(), "the copy is temporary");
    }

    #[test]
    fn a_rules_archive_goes_to_the_rules() {
        let setup = Setup::new();
        let hayabusa = release_zip("hayabusa", "4.5.2", "win-x64");
        let hayabusa = setup.save("hayabusa.zip", &hayabusa);
        let zip = setup.save("rules.zip", &rules_archive(b"x"));
        // Given first, it still goes to the Hayabusa installed with it.
        let report = setup.offline(&from(&[&zip, &hayabusa]));
        assert_eq!(report.refused, vec![]);
        assert_eq!(report.rules.unwrap().status, RulesStatus::Updated);
        let rules = setup.folder.dir().join("hayabusa/4.5.2/rules");
        assert_eq!(fs::read(rules.join("sigma/a.yml")).unwrap(), b"x");
        assert!(!rules.join(".git").exists());
    }

    #[test]
    fn takajo_sidecars_stay_beside_the_binary() {
        let setup = Setup::new();
        let report = setup.online(&windows());
        let dir = report.tools[1].bin.as_ref().unwrap().parent().unwrap();
        for sidecar in [
            "duckdb.dll",
            "pcre64.dll",
            "sqlite3_64.dll",
            "templates/index.template",
        ] {
            assert!(dir.join(sidecar).is_file(), "{sidecar}");
        }
    }

    #[test]
    fn takajo_unavailable_still_installs_hayabusa() {
        let setup = Setup::new();
        setup.release(Tool::Hayabusa, "4.5.2", "win-x86");
        let report = setup.online(&InstallOptions {
            platform: Platform {
                os: Os::Windows,
                arch: Arch::X86,
            },
            ..InstallOptions::default()
        });
        assert_eq!(
            statuses(&report),
            [
                (Tool::Hayabusa, OutcomeStatus::Installed),
                (Tool::Takajo, OutcomeStatus::Unavailable)
            ],
            "{report:#?}"
        );
        assert!(report.tools[1].message.is_some());
        assert_eq!(setup.versions(Tool::Takajo), Vec::<String>::new());
    }

    #[test]
    fn rate_limited_changes_nothing_on_disk() {
        let setup = Setup::new();
        setup.fake.set_fault(Some(Fault::RateLimited));
        let refused = || {
            let report = setup.online(&windows());
            for outcome in &report.tools {
                assert_eq!(outcome.status, OutcomeStatus::Failed);
                let message = outcome.message.as_deref().unwrap();
                assert!(message.contains("GITHUB_TOKEN"), "{message}");
                assert!(message.contains("--from"), "{message}");
            }
            assert_eq!(report.tools.len(), 2);
        };
        refused();
        assert!(!setup.folder.dir().exists());

        setup.fake.set_fault(None);
        setup.online(&windows());
        let before = setup.snapshot();
        setup.fake.set_fault(Some(Fault::RateLimited));
        refused();
        assert!(setup.snapshot() == before);
    }

    #[test]
    fn without_github_or_zips_nothing_is_installed() {
        let setup = Setup::new();
        let report = setup.offline(&windows());
        assert_eq!(
            statuses(&report),
            BOTH.map(|tool| (tool, OutcomeStatus::Failed))
        );
        let message = report.tools[0].message.as_deref().unwrap();
        assert!(message.contains("--from"), "{message}");
        assert!(!setup.folder.dir().exists());
    }

    /// Zips made on Windows record no executable bit.
    #[cfg(unix)]
    #[test]
    fn the_binary_is_made_executable() {
        use std::os::unix::fs::PermissionsExt;
        let setup = Setup::new();
        let mut original =
            zip::ZipArchive::new(Cursor::new(release_zip("takajo", "2.17.0", "win-x64"))).unwrap();
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for i in 0..original.len() {
            let mut entry = original.by_index(i).unwrap();
            let options = SimpleFileOptions::default().unix_permissions(0o600);
            zip.start_file(entry.name(), options).unwrap();
            std::io::copy(&mut entry, &mut zip).unwrap();
        }
        let zip = setup.save("t.zip", &zip.finish().unwrap().into_inner());
        let report = setup.offline(&from(&[&zip]));
        let bin = report.tools[0].bin.as_ref().expect("installed");
        let mode = fs::metadata(bin).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
    }
}
