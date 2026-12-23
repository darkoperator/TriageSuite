//! What a zip that the user brought holds. Browsers rename downloads, so its
//! contents say, and its name is only used to talk about it.

use std::fs::File;
use std::io::BufReader;
use std::path::Path;

use zip::ZipArchive;

use crate::platform::{binary_name, parse_build};
use crate::unzip::{safe_parts, zip_error};
use crate::{asset_suffix, Platform, Tool, ToolsError};

/// GitHub names an archive's top folder after the repository on the website
/// ("Download ZIP"), and after its owner too in the API.
const RULES_TOPS: [&str; 2] = ["hayabusa-rules-", "Yamato-Security-hayabusa-rules-"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identified {
    /// A release of a tool, for the platform that `suffix` stands for.
    Release {
        tool: Tool,
        version: String,
        suffix: String,
    },
    /// The hayabusa-rules repository, all of it in the folder `top`.
    RulesArchive { top: String },
}

/// Tells what `zip` holds, refusing a release that is not for this machine.
pub fn identify(zip: &Path) -> Result<Identified, ToolsError> {
    identify_for(zip, Platform::current())
}

/// Tells what `zip` holds, refusing a release that is not for `platform`.
pub fn identify_for(zip: &Path, platform: Platform) -> Result<Identified, ToolsError> {
    let identified = contents(zip)?;
    if let Identified::Release { tool, suffix, .. } = &identified {
        let tool = *tool;
        let needed = asset_suffix(tool, platform).ok_or(ToolsError::NoAsset { tool, platform })?;
        if suffix != needed {
            return Err(ToolsError::WrongPlatform {
                file: file_name(zip),
                suffix: needed.to_string(),
            });
        }
    }
    Ok(identified)
}

fn contents(zip: &Path) -> Result<Identified, ToolsError> {
    let file = File::open(zip).map_err(ToolsError::io(zip))?;
    let mut archive = ZipArchive::new(BufReader::new(file)).map_err(|e| zip_error(zip, e))?;

    let mut releases = Vec::new();
    let mut tops: Vec<String> = Vec::new();
    // Folders at the root, and those directly in them.
    let mut has_rules_folder = false;
    let mut has_rule_sets = false;
    for i in 0..archive.len() {
        let entry = archive.by_index_raw(i).map_err(|e| zip_error(zip, e))?;
        let parts = safe_parts(entry.name())
            .ok_or_else(|| ToolsError::UnsafeEntry(entry.name().to_string()))?;
        let Some((first, rest)) = parts.split_first() else {
            continue;
        };
        if !tops.iter().any(|top| top == first) {
            tops.push(first.to_string());
        }
        let is_folder = |depth: usize| parts.len() > depth || entry.is_dir();
        if rest.is_empty() && !entry.is_dir() {
            releases.extend(release_of(first));
        }
        has_rules_folder |= *first == "rules" && is_folder(1);
        has_rule_sets |= matches!(rest.first(), Some(&("hayabusa" | "sigma"))) && is_folder(2);
    }

    let not_recognised = |why: &str| {
        Err(ToolsError::NotRecognised(format!(
            "{} {why}",
            file_name(zip)
        )))
    };
    if releases.len() > 1 {
        return not_recognised(
            "holds builds for several platforms; use the release zip for this platform only",
        );
    }
    if let Some(release) = releases.pop() {
        let hayabusa = matches!(
            release,
            Identified::Release {
                tool: Tool::Hayabusa,
                ..
            }
        );
        // The live-response packages hold the rules as one encoded file.
        if hayabusa && !has_rules_folder {
            return not_recognised(
                "is a Hayabusa release without its rules folder, such as a live-response package; use the full release zip",
            );
        }
        return Ok(release);
    }
    match <[String; 1]>::try_from(tops) {
        Ok([top]) if has_rule_sets && RULES_TOPS.iter().any(|name| top.starts_with(name)) => {
            Ok(Identified::RulesArchive { top })
        }
        _ => not_recognised(
            "is neither a Hayabusa or Takajo release zip nor an archive of hayabusa-rules",
        ),
    }
}

/// The release whose binary has this name.
fn release_of(file: &str) -> Option<Identified> {
    let (tool, version, suffix) = parse_build(file.strip_suffix(".exe").unwrap_or(file))?;
    (binary_name(tool, version, suffix) == file).then(|| Identified::Release {
        tool,
        version: version.to_string(),
        suffix: suffix.to_string(),
    })
}

/// A file's name, for messages.
pub(crate) fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy()
        .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Arch, Os};
    use std::io::Write;
    use triage_testkit::fake_github::release_zip;
    use zip::write::SimpleFileOptions;

    /// Identifies a zip of empty files (or folders, ending in `/`), saved
    /// under a name that says nothing.
    fn identified(names: &[&str]) -> Result<Identified, ToolsError> {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("download.zip");
        let mut zip = zip::ZipWriter::new(File::create(&path).unwrap());
        for name in names {
            if name.ends_with('/') {
                zip.add_directory(*name, SimpleFileOptions::default())
                    .unwrap();
            } else {
                zip.start_file(*name, SimpleFileOptions::default()).unwrap();
                zip.write_all(b"x").unwrap();
            }
        }
        zip.finish().unwrap();
        contents(&path)
    }

    fn release(tool: Tool, version: &str, suffix: &str) -> Identified {
        Identified::Release {
            tool,
            version: version.to_string(),
            suffix: suffix.to_string(),
        }
    }

    fn refusal(names: &[&str]) -> String {
        match identified(names) {
            Err(ToolsError::NotRecognised(message)) => message,
            other => panic!("{names:?}: {other:?}"),
        }
    }

    #[test]
    fn a_release_is_known_by_the_binary_in_it() {
        let tmp = tempfile::tempdir().unwrap();
        for (tool, version, suffix) in [
            (Tool::Hayabusa, "4.5.2", "win-x64"),
            (Tool::Hayabusa, "4.5.2", "lin-aarch64-musl"),
            (Tool::Takajo, "2.17.0", "mac-aarch64"),
            (Tool::Takajo, "2.17.0", "lin-x64-gnu"),
        ] {
            // A name that claims something else.
            let path = tmp.path().join("takajo-1.0.0-win-x64.zip");
            std::fs::write(&path, release_zip(tool.key(), version, suffix)).unwrap();
            assert_eq!(contents(&path).unwrap(), release(tool, version, suffix));
        }
    }

    #[test]
    fn a_release_for_another_platform_is_refused() {
        let on = |os, arch| Platform { os, arch };
        let tmp = tempfile::tempdir().unwrap();
        let save = |name: &str, tool: &str, suffix: &str| {
            let path = tmp.path().join(name);
            std::fs::write(&path, release_zip(tool, "1.2.3", suffix)).unwrap();
            path
        };
        let hayabusa = save("h.zip", "hayabusa", "win-x64");
        let takajo = save("t.zip", "takajo", "win-x64");

        let windows = on(Os::Windows, Arch::X86_64);
        let expected = release(Tool::Hayabusa, "1.2.3", "win-x64");
        assert_eq!(identify_for(&hayabusa, windows).unwrap(), expected);
        // The x64 Takajo is the one for Windows on ARM; Hayabusa has its own.
        let arm = on(Os::Windows, Arch::Aarch64);
        assert!(identify_for(&takajo, arm).is_ok());
        match identify_for(&hayabusa, arm) {
            Err(ToolsError::WrongPlatform { file, suffix }) => {
                assert_eq!((file.as_str(), suffix.as_str()), ("h.zip", "win-aarch64"));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            identify_for(&takajo, on(Os::Linux, Arch::Aarch64)),
            Err(ToolsError::NoAsset { .. })
        ));

        // On its own, `identify` means this machine.
        assert!(matches!(
            identify(&save("o.zip", "hayabusa", "lin-riscv-musl")),
            Err(ToolsError::WrongPlatform { .. } | ToolsError::NoAsset { .. })
        ));
    }

    #[test]
    fn a_rules_archive_is_known_by_its_top_folder() {
        for top in [
            "hayabusa-rules-main",
            "Yamato-Security-hayabusa-rules-1a2b3c4",
        ] {
            for inside in ["hayabusa/builtin/a.yml", "sigma/"] {
                let names = [
                    format!("{top}/"),
                    format!("{top}/README.md"),
                    format!("{top}/{inside}"),
                ];
                let names: Vec<&str> = names.iter().map(String::as_str).collect();
                let expected = Identified::RulesArchive {
                    top: top.to_string(),
                };
                assert_eq!(identified(&names).unwrap(), expected);
            }
        }
        for not_rules in [
            &["hayabusa-rules-main/README.md"][..],
            &["hayabusa-rules-main/sigma"],
            &["other-main/sigma/a.yml"],
            &["hayabusa-rules-main/sigma/a.yml", "more.txt"],
            &["hayabusa-rules-main/sigma/a.yml", "other/a.yml"],
        ] {
            let message = refusal(not_rules);
            assert!(message.starts_with("download.zip is neither"), "{message}");
        }
    }

    #[test]
    fn other_packages_of_a_release_are_refused() {
        let several = refusal(&[
            "hayabusa-4.5.2-win-x64.exe",
            "hayabusa-4.5.2-mac-x64",
            "rules/a.yml",
        ]);
        assert!(several.contains("several platforms"), "{several}");
        let live = refusal(&["hayabusa-4.5.2-win-x64.exe", "encoded_rules.yml"]);
        assert!(live.contains("live-response"), "{live}");
    }

    #[test]
    fn only_a_binary_at_the_root_makes_a_release() {
        for names in [
            &["bin/takajo-2.17.0-win-x64.exe"][..],
            &["takajo-2.17.0-win-x64.exe/"],
            &["takajo-2.17.0-win-x64"],
            &["takajo-2.17.0-mac-x64.exe"],
            &["takajo-2.17.0-win-x64.exe.sha256"],
            &["takajo-latest-win-x64.exe"],
            &["takajo.exe"],
            &[],
        ] {
            refusal(names);
        }
    }

    #[test]
    fn an_unsafe_zip_or_no_zip_at_all_is_an_error() {
        assert!(matches!(
            identified(&["takajo-2.17.0-win-x64.exe", "../evil"]),
            Err(ToolsError::UnsafeEntry(_))
        ));
        let tmp = tempfile::tempdir().unwrap();
        let page = tmp.path().join("hayabusa-4.5.2-win-x64.zip");
        std::fs::write(&page, "<html>").unwrap();
        assert!(matches!(contents(&page), Err(ToolsError::NotRecognised(_))));
        assert!(matches!(
            contents(&tmp.path().join("absent.zip")),
            Err(ToolsError::Io { .. })
        ));
    }
}
