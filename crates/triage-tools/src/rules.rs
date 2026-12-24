//! Hayabusa's detection rules, which are updated apart from its releases.

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::Serialize;
use triage_core::timestamp::{dt_to_iso8601, system_time_to_datetime};

use crate::folder::{change_or_restore, replace_folder, restore_backup};
use crate::identify::file_name;
use crate::install::hash;
use crate::{extract, identify, probe, Folder, FolderLock, Github, Identified, Tool, ToolsError};

const REPO: &str = "Yamato-Security/hayabusa-rules";
/// Long enough for a slow connection. Stopping it early can leave the
/// repository locked.
const UPDATE_TIMEOUT: Duration = Duration::from_secs(10 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RulesStatus {
    /// They are the latest now, or those of the archive.
    Updated,
    /// The rules that were there still are.
    Failed,
    /// Hayabusa is not installed, so there are none.
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RulesOutcome {
    pub status: RulesStatus,
    /// The [`newest_mtime`] of the rules that are there now.
    pub newest_utc: Option<String>,
    /// Of the archive that the user gave, in hex; there is no digest from
    /// GitHub to check it against.
    pub sha256: Option<String>,
    /// Why they were not updated.
    pub message: Option<String>,
}

/// Brings the rules of the installed Hayabusa up to date from GitHub. The
/// caller must not hold the folder's lock.
///
/// Rules that came with a release are a git repository, which Hayabusa
/// updates itself. Imported ones are not, and are replaced as a whole.
pub fn update_online(folder: &Folder, gh: &Github) -> RulesOutcome {
    let update = || {
        let Some(hayabusa) = Hayabusa::lock(folder)? else {
            return Ok(not_installed());
        };
        if hayabusa.rules.join(".git").exists() {
            update_repository(folder, &hayabusa, UPDATE_TIMEOUT)?;
        } else {
            let branch = gh.default_branch(REPO)?;
            let download = folder.stage(Tool::Hayabusa)?;
            let zip = download.dir().join("hayabusa-rules.zip");
            gh.archive(REPO, &branch, &zip, &mut |_, _| {})?;
            replace_rules(folder, &zip, &hayabusa.rules)?;
        }
        Ok(updated(&hayabusa.rules))
    };
    update().unwrap_or_else(|e| failed(folder, &e))
}

/// Replaces the rules of the installed Hayabusa with those in `zip`, an
/// archive of the hayabusa-rules repository. On an error they are as they
/// were. The caller must not hold the folder's lock.
pub fn import_archive(folder: &Folder, zip: &Path) -> Result<RulesOutcome, ToolsError> {
    let Some(hayabusa) = Hayabusa::lock(folder)? else {
        return Ok(not_installed());
    };
    // First as the user named it, so that an error names it too.
    identify(zip)?;
    // What is used has to be what was hashed.
    let staging = folder.stage(Tool::Hayabusa)?;
    let copy = staging.dir().join(file_name(zip));
    let sha256 = hash(zip, Some(&copy))?;
    replace_rules(folder, &copy, &hayabusa.rules)?;
    Ok(RulesOutcome {
        sha256: Some(sha256),
        ..updated(&hayabusa.rules)
    })
}

/// The installed Hayabusa, kept from changing.
struct Hayabusa {
    bin: PathBuf,
    rules: PathBuf,
    _lock: FolderLock,
}

impl Hayabusa {
    /// `None`, and nothing created, when it is not installed.
    fn lock(folder: &Folder) -> Result<Option<Hayabusa>, ToolsError> {
        if Hayabusa::paths(folder)?.is_none() {
            return Ok(None);
        }
        let lock = folder.lock()?;
        // Again, because another install may just have finished.
        let Some((bin, rules)) = Hayabusa::paths(folder)? else {
            return Ok(None);
        };
        // Left by an update that was killed. Later it would undo this one.
        restore_backup(&rules)?;
        Ok(Some(Hayabusa {
            bin,
            rules,
            _lock: lock,
        }))
    }

    /// Its binary and its rules folder.
    fn paths(folder: &Folder) -> Result<Option<(PathBuf, PathBuf)>, ToolsError> {
        let current = folder.installed()?.tools.remove(Tool::Hayabusa.key());
        Ok(current
            .map(|current| folder.dir().join(current.bin))
            .filter(|bin| bin.is_file())
            .map(|bin| {
                let rules = bin.with_file_name("rules");
                (bin, rules)
            }))
    }
}

/// Puts the rules in `zip` in the place of the folder `rules`, all of it: its
/// `.git` would describe files that are gone. The caller holds the lock.
fn replace_rules(folder: &Folder, zip: &Path, rules: &Path) -> Result<(), ToolsError> {
    let Identified::RulesArchive { top } = identify(zip)? else {
        return Err(ToolsError::NotRecognised(format!(
            "{} is not an archive of hayabusa-rules",
            file_name(zip)
        )));
    };
    let staging = folder.stage(Tool::Hayabusa)?;
    let staged = staging.dir().join("rules");
    extract(zip, &staged, Some(&top))?;
    replace_folder(&staged, rules)
}

/// Updates rules that are a git repository. Hayabusa resets them before it
/// fetches, so a failure would lose changes to them without the backup.
fn update_repository(
    folder: &Folder,
    hayabusa: &Hayabusa,
    timeout: Duration,
) -> Result<(), ToolsError> {
    let staging = folder.stage(Tool::Hayabusa)?;
    change_or_restore(&staging, &hayabusa.rules, || {
        run_update_rules(&hayabusa.bin, timeout)
    })
}

/// Lets Hayabusa update its rules, and tells whether it did.
fn run_update_rules(bin: &Path, timeout: Duration) -> Result<(), ToolsError> {
    let ran = probe::run(bin, "update-rules", timeout, &|| false)?;
    // Hayabusa (4.5.2) exits with 0 when this fails; only its error output,
    // empty otherwise, tells.
    let errors: Vec<&str> = ran
        .stderr
        .lines()
        .filter_map(|line| line.split_once("[ERROR]"))
        // Up to the next colour code.
        .map(|(_, error)| error.split('\x1b').next().unwrap_or_default().trim())
        .collect();
    let why = if !errors.is_empty() {
        errors.join("; ")
    } else if !ran.status.success() {
        ran.status.to_string()
    } else {
        return Ok(());
    };
    Err(ToolsError::ProbeFailed(format!(
        "hayabusa update-rules failed: {why}"
    )))
}

fn updated(rules: &Path) -> RulesOutcome {
    RulesOutcome {
        status: RulesStatus::Updated,
        newest_utc: newest_utc(rules),
        sha256: None,
        message: None,
    }
}

/// The outcome when `error` kept the rules from being updated.
pub fn failed(folder: &Folder, error: &ToolsError) -> RulesOutcome {
    let rules = Hayabusa::paths(folder).ok().flatten();
    RulesOutcome {
        status: RulesStatus::Failed,
        newest_utc: rules.and_then(|(_, rules)| newest_utc(&rules)),
        sha256: None,
        message: Some(error.to_string()),
    }
}

fn not_installed() -> RulesOutcome {
    RulesOutcome {
        status: RulesStatus::Skipped,
        newest_utc: None,
        sha256: None,
        message: Some("Hayabusa is not installed, so it has no rules to update".to_string()),
    }
}

/// [`newest_mtime`] as ISO 8601 text.
pub fn newest_utc(rules: &Path) -> Option<String> {
    newest_mtime(rules)
        .and_then(system_time_to_datetime)
        .map(dt_to_iso8601)
}

/// The newest modification time of any file under `dir`, recursively.
/// Symlinks are not followed, so a link cycle cannot loop.
pub fn newest_mtime(dir: &Path) -> Option<SystemTime> {
    let mut newest: Option<SystemTime> = None;
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let Ok(meta) = entry.path().symlink_metadata() else {
                continue;
            };
            if meta.is_dir() {
                pending.push(entry.path());
            } else if meta.is_file() {
                if let Ok(modified) = meta.modified() {
                    newest = Some(newest.map_or(modified, |n| n.max(modified)));
                }
            }
        }
    }
    newest
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Progress;
    use crate::{install, Arch, InstallOptions, InstallReport, Os, OutcomeStatus, Platform};
    use std::fs;
    use std::io::{Cursor, Write};
    use tempfile::TempDir;
    use triage_testkit::fake_github::{release_zip, FakeGithub, Fault};
    use zip::write::SimpleFileOptions;

    const TOP: &str = "Yamato-Security-hayabusa-rules-1a2b3c4";

    struct Setup {
        tmp: TempDir,
        folder: Folder,
        fake: FakeGithub,
        gh: Github,
    }

    impl Setup {
        /// GitHub has a Hayabusa release and the rules' repository; nothing
        /// is installed.
        fn new() -> Setup {
            let tmp = tempfile::tempdir().unwrap();
            let fake = FakeGithub::start();
            let name = "hayabusa-4.5.2-win-x64.zip".to_string();
            let zip = release_zip("hayabusa", "4.5.2", "win-x64");
            fake.set_release(Tool::Hayabusa.repo(), "v4.5.2", vec![(name, zip)]);
            fake.set_archive(
                "Yamato-Security/hayabusa-rules",
                "main",
                archive(TOP, "from GitHub"),
            );
            Setup {
                folder: Folder::open(tmp.path().join("Ana María").join("tools")).unwrap(),
                gh: Github::new(fake.base_url(), None),
                fake,
                tmp,
            }
        }

        /// The same, with Hayabusa installed from its zip and its rules as
        /// they came: a git repository.
        fn with_hayabusa() -> Setup {
            let setup = Setup::new();
            let zip = setup.save("hayabusa.zip", &release_zip("hayabusa", "4.5.2", "win-x64"));
            let report = setup.install(vec![zip], &mut |_| {});
            assert_eq!(report.tools[0].status, OutcomeStatus::Installed);
            assert!(setup.rules().join(".git").is_dir());
            setup
        }

        fn install(&self, from: Vec<PathBuf>, progress: &mut dyn FnMut(Progress)) -> InstallReport {
            let opts = InstallOptions {
                tools: vec![Tool::Hayabusa],
                from,
                platform: Platform {
                    os: Os::Windows,
                    arch: Arch::X86_64,
                },
                ..InstallOptions::default()
            };
            install(&self.folder, Some(&self.gh), &opts, progress)
        }

        fn save(&self, name: &str, zip: &[u8]) -> PathBuf {
            let path = self.tmp.path().join(name);
            fs::write(&path, zip).unwrap();
            path
        }

        fn version_dir(&self) -> PathBuf {
            self.folder.dir().join("hayabusa").join("4.5.2")
        }

        fn rules(&self) -> PathBuf {
            self.version_dir().join("rules")
        }

        fn assert_original_rules(&self) {
            assert!(self.rules().join(".git/HEAD").is_file());
            assert!(self.rules().join("hayabusa/example.yml").is_file());
            assert!(!self.rules().join("sigma").exists());
            self.assert_tidy();
        }

        /// Nothing temporary is left in the tool's folder or the version's.
        fn assert_tidy(&self) {
            for dir in [self.folder.dir().join("hayabusa"), self.version_dir()] {
                for entry in fs::read_dir(dir).unwrap() {
                    let name = entry.unwrap().file_name().into_string().unwrap();
                    assert!(!name.starts_with('.'), "{name} was left behind");
                }
            }
        }
    }

    fn archive(top: &str, rule: &str) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        for name in ["sigma/new.yml", "config/channel.txt"] {
            zip.start_file(format!("{top}/{name}"), SimpleFileOptions::default())
                .unwrap();
            zip.write_all(rule.as_bytes()).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    fn utc(time: SystemTime) -> Option<String> {
        triage_core::timestamp::system_time_to_datetime(time)
            .map(triage_core::timestamp::dt_to_iso8601)
    }

    #[test]
    fn update_runs_hayabusa_update_rules_when_rules_are_a_git_repo() {
        let setup = Setup::with_hayabusa();
        let outcome = update_online(&setup.folder, &setup.gh);
        assert_eq!(outcome.status, RulesStatus::Updated, "{outcome:?}");
        assert_eq!(outcome.message, None);
        assert!(setup.rules().join(".updated").is_file());
        assert_eq!(
            outcome.newest_utc,
            utc(newest_mtime(&setup.rules()).unwrap())
        );
        assert!(outcome.newest_utc.is_some());
        assert!(setup.fake.requests().is_empty(), "Hayabusa does it itself");
        setup.assert_original_rules();
    }

    #[test]
    fn after_an_offline_import_online_update_uses_the_archive() {
        let setup = Setup::with_hayabusa();
        let zip = setup.save("rules.zip", &archive("hayabusa-rules-main", "by hand"));
        import_archive(&setup.folder, &zip).unwrap();
        let outcome = update_online(&setup.folder, &setup.gh);
        assert_eq!(outcome.status, RulesStatus::Updated, "{outcome:?}");
        let rule = fs::read_to_string(setup.rules().join("sigma/new.yml")).unwrap();
        assert_eq!(rule, "from GitHub");
        assert!(!setup.rules().join(".updated").exists());
        setup.assert_tidy();
    }

    #[test]
    fn an_import_replaces_rules_and_drops_the_old_git() {
        // The website's name for the top folder, and the API's.
        for top in ["hayabusa-rules-main", TOP] {
            let setup = Setup::with_hayabusa();
            // Git makes its objects read-only.
            let object = setup.rules().join(".git/object");
            fs::write(&object, "x").unwrap();
            let mut mode = fs::metadata(&object).unwrap().permissions();
            mode.set_readonly(true);
            fs::set_permissions(&object, mode).unwrap();

            let zip = setup.save("rules (1).zip", &archive(top, "by hand"));
            let outcome = import_archive(&setup.folder, &zip).unwrap();
            assert_eq!(outcome.status, RulesStatus::Updated);
            assert_eq!(
                outcome.newest_utc,
                utc(newest_mtime(&setup.rules()).unwrap())
            );
            let mut names: Vec<_> = fs::read_dir(setup.rules())
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            assert_eq!(names, ["config", "sigma"]);
            assert!(setup.fake.requests().is_empty());
            setup.assert_tidy();
        }
    }

    #[test]
    fn a_failed_rules_update_is_a_warning_and_keeps_the_rules() {
        let setup = Setup::new();
        let report = setup.install(Vec::new(), &mut |p| {
            if p == Progress::UpdatingRules {
                fs::write(setup.version_dir().join("no-network"), "").unwrap();
            }
        });
        assert_eq!(report.tools[0].status, OutcomeStatus::Installed);
        let rules = report.rules.unwrap();
        assert_eq!(rules.status, RulesStatus::Failed, "{rules:?}");
        let message = rules.message.unwrap();
        assert!(message.contains("Failed git fetch"), "{message}");
        assert!(!message.contains('\x1b'), "{message:?}");
        assert!(rules.newest_utc.is_some(), "of the rules that are there");
        setup.assert_original_rules();
    }

    /// Every file in `dir`: its path, contents, time and whether it is
    /// read-only.
    fn files(dir: &Path) -> Vec<(PathBuf, Vec<u8>, SystemTime, bool)> {
        let mut found = Vec::new();
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                found.extend(files(&path));
            } else {
                let meta = path.metadata().unwrap();
                let read_only = meta.permissions().readonly();
                let contents = fs::read(&path).unwrap();
                found.push((path, contents, meta.modified().unwrap(), read_only));
            }
        }
        found.sort();
        found
    }

    /// Hayabusa resets the rules before it fetches, so a failed update has
    /// changed them.
    #[test]
    fn rules_that_a_failed_update_changed_are_restored() {
        let setup = Setup::with_hayabusa();
        let edited = setup.rules().join("hayabusa/example.yml");
        fs::write(&edited, "title: Edited here").unwrap();
        let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_100_000_000);
        let file = fs::File::options().write(true).open(&edited).unwrap();
        file.set_modified(old).unwrap();
        drop(file);
        // As git makes its objects.
        let object = setup.rules().join(".git/object");
        fs::write(&object, "x").unwrap();
        let mut mode = fs::metadata(&object).unwrap().permissions();
        mode.set_readonly(true);
        fs::set_permissions(&object, mode).unwrap();
        fs::create_dir(setup.rules().join(".git/refs")).unwrap();
        let before = files(&setup.rules());

        fs::write(setup.version_dir().join("break-rules"), "").unwrap();
        let outcome = update_online(&setup.folder, &setup.gh);
        assert_eq!(outcome.status, RulesStatus::Failed, "{outcome:?}");
        let message = outcome.message.unwrap();
        assert!(message.contains("Failed to update rules"), "{message}");
        assert!(files(&setup.rules()) == before);
        assert!(setup.rules().join(".git/refs").is_dir());
        setup.assert_tidy();

        fs::write(setup.version_dir().join("break-rules"), "hang").unwrap();
        let hayabusa = Hayabusa::lock(&setup.folder).unwrap().unwrap();
        let result = update_repository(&setup.folder, &hayabusa, Duration::from_secs(2));
        let message = result.unwrap_err().to_string();
        assert!(message.contains("did not answer"), "{message}");
        assert!(files(&setup.rules()) == before);
        setup.assert_tidy();
    }

    /// The states that a kill can leave: during the update, and while the
    /// copy is being put back.
    #[test]
    fn an_update_that_was_killed_is_undone() {
        for restoring in [false, true] {
            let setup = Setup::with_hayabusa();
            let before = files(&setup.rules());
            let backup = setup.version_dir().join(".backup-rules");
            let interrupt = || {
                fs::rename(setup.rules(), &backup).unwrap();
                let broken = if restoring {
                    ".replaced-rules"
                } else {
                    "rules"
                };
                let broken = setup.version_dir().join(broken);
                fs::create_dir(&broken).unwrap();
                fs::write(broken.join("half.yml"), "").unwrap();
            };
            interrupt();
            Folder::open(setup.folder.dir()).unwrap();
            assert!(files(&setup.rules()) == before);
            setup.assert_tidy();

            // Without a new open, an import must not be undone later.
            interrupt();
            let zip = setup.save("rules.zip", &archive(TOP, "by hand"));
            import_archive(&setup.folder, &zip).unwrap();
            Folder::open(setup.folder.dir()).unwrap();
            assert!(setup.rules().join("sigma/new.yml").is_file());
            setup.assert_tidy();
        }
    }

    #[test]
    fn a_failed_archive_download_keeps_the_rules() {
        let setup = Setup::with_hayabusa();
        fs::remove_dir_all(setup.rules().join(".git")).unwrap();
        for (fault, expected) in [
            (Fault::RateLimited, "GITHUB_TOKEN"),
            (Fault::NoDownloads, "--from"),
            (Fault::DropMidBody, "--from"),
        ] {
            setup.fake.set_fault(Some(fault));
            let outcome = update_online(&setup.folder, &setup.gh);
            assert_eq!(outcome.status, RulesStatus::Failed, "{fault:?}");
            let message = outcome.message.unwrap();
            assert!(message.contains(expected), "{message}");
            assert!(setup.rules().join("hayabusa/example.yml").is_file());
            setup.assert_tidy();
        }
    }

    #[test]
    fn what_is_not_a_rules_archive_is_refused() {
        let setup = Setup::with_hayabusa();
        let takajo = crate::asset_suffix(Tool::Takajo, Platform::current()).unwrap_or("win-x64");
        for zip in [
            release_zip("takajo", "2.17.0", takajo),
            archive("other-main", "x"),
            b"<html>".to_vec(),
        ] {
            let zip = setup.save("rules.zip", &zip);
            assert!(import_archive(&setup.folder, &zip).is_err());
            setup.assert_original_rules();
        }
    }

    #[test]
    fn without_hayabusa_there_is_nothing_to_update() {
        let setup = Setup::new();
        let zip = setup.save("rules.zip", &archive(TOP, "by hand"));
        for outcome in [
            update_online(&setup.folder, &setup.gh),
            import_archive(&setup.folder, &zip).unwrap(),
            setup.install(vec![zip.clone()], &mut |_| {}).rules.unwrap(),
        ] {
            assert_eq!(outcome.status, RulesStatus::Skipped);
            let message = outcome.message.unwrap();
            assert!(message.contains("Hayabusa is not installed"), "{message}");
            assert!(!setup.folder.dir().exists());
        }
        assert!(setup.fake.requests().is_empty());
    }

    #[test]
    fn a_swap_that_was_killed_is_undone() {
        let setup = Setup::with_hayabusa();
        let aside = setup.version_dir().join(".replaced-rules");
        fs::rename(setup.rules(), &aside).unwrap();
        Folder::open(setup.folder.dir()).unwrap();
        setup.assert_original_rules();

        // Killed later: the new rules are in place, the old ones not removed.
        fs::create_dir(&aside).unwrap();
        Folder::open(setup.folder.dir()).unwrap();
        setup.assert_original_rules();
    }

    #[test]
    fn the_newest_file_counts_wherever_it_is() {
        let tmp = tempfile::tempdir().unwrap();
        assert_eq!(newest_mtime(tmp.path()), None);
        assert_eq!(newest_mtime(&tmp.path().join("absent")), None);
        let deep = tmp.path().join("sigma/builtin");
        fs::create_dir_all(&deep).unwrap();
        let at = |secs| SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
        for (path, secs) in [
            (tmp.path().join("old.yml"), 1_000_000_000),
            (deep.join("new.yml"), 1_100_000_000),
        ] {
            let file = fs::File::create(path).unwrap();
            file.set_modified(at(secs)).unwrap();
        }
        assert_eq!(newest_mtime(tmp.path()), Some(at(1_100_000_000)));
    }
}
