//! Unpacking a release or rules zip without letting it write anywhere else.

use std::fs::{self, File};
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use zip::extra_fields::ExtraField;
use zip::result::ZipError;
use zip::ZipArchive;

use crate::ToolsError;

/// Unpacks `zip` into `into` and returns the files written, relative to it.
///
/// `into` is created, or must be an empty folder and not a link: with nothing
/// there beforehand, and no links made here, no entry can be led elsewhere.
///
/// Every entry is checked before anything is written: one that climbs out,
/// is absolute or is a symlink refuses the whole zip. `strip_top` names a
/// folder that holds everything in the zip and is left out of the result.
///
/// Files keep the time of their last change when the zip has it in UTC, which
/// is how old the rules are. The other time in a zip has no time zone.
pub fn extract(
    zip: &Path,
    into: &Path,
    strip_top: Option<&str>,
) -> Result<Vec<PathBuf>, ToolsError> {
    let file = File::open(zip).map_err(ToolsError::io(zip))?;
    let mut archive = ZipArchive::new(BufReader::new(file)).map_err(|e| zip_error(zip, e))?;

    let mut paths = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let entry = archive.by_index_raw(i).map_err(|e| zip_error(zip, e))?;
        let parts = safe_parts(entry.name())
            .filter(|_| !entry.is_symlink())
            .ok_or_else(|| ToolsError::UnsafeEntry(entry.name().to_string()))?;
        let parts = match strip_top {
            None => &parts[..],
            Some(top) => match parts.split_first() {
                Some((first, rest)) if *first == top => rest,
                _ => {
                    return Err(ToolsError::NotRecognised(format!(
                        "{}: {:?} is not in the folder {top:?}",
                        zip.display(),
                        entry.name()
                    )))
                }
            },
        };
        paths.push(parts.iter().collect::<PathBuf>());
    }

    fresh_folder(into).map_err(ToolsError::io(into))?;
    let mut files = Vec::new();
    #[cfg(unix)]
    let mut folder_modes = Vec::new();
    for (i, path) in paths.into_iter().enumerate() {
        let mut entry = archive.by_index(i).map_err(|e| zip_error(zip, e))?;
        let target = into.join(&path);
        if entry.is_dir() {
            fs::create_dir_all(&target).map_err(ToolsError::io(&target))?;
            #[cfg(unix)]
            if let Some(mode) = permissions(&entry, 0o700).filter(|_| target != into) {
                folder_modes.push((target, mode));
            }
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(ToolsError::io(parent))?;
        }
        let mut out = File::create_new(&target).map_err(ToolsError::io(&target))?;
        io::copy(&mut entry, &mut out).map_err(ToolsError::io(&target))?;
        if let Some(time) = modified(&entry) {
            out.set_modified(time).map_err(ToolsError::io(&target))?;
        }
        #[cfg(unix)]
        if let Some(mode) = permissions(&entry, 0) {
            out.set_permissions(mode).map_err(ToolsError::io(&target))?;
        }
        files.push(path);
    }
    // Once everything is written, so that no mode can get in the way.
    #[cfg(unix)]
    for (path, mode) in folder_modes {
        fs::set_permissions(&path, mode).map_err(ToolsError::io(&path))?;
    }
    Ok(files)
}

/// When an entry was last changed, if the zip says so in UTC.
fn modified(entry: &zip::read::ZipFile<'_, impl io::Read>) -> Option<SystemTime> {
    let seconds = entry.extra_data_fields().find_map(|field| match field {
        ExtraField::ExtendedTimestamp(times) => times.mod_time(),
        _ => None,
    })?;
    Some(SystemTime::UNIX_EPOCH + Duration::from_secs(seconds.into()))
}

/// Creates `dir`, or checks that it is an empty folder and not a link.
fn fresh_folder(dir: &Path) -> io::Result<()> {
    let refuse = |why| Err(io::Error::new(io::ErrorKind::AlreadyExists, why));
    match fs::symlink_metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => fs::create_dir_all(dir),
        Err(e) => Err(e),
        Ok(found) if found.is_symlink() => refuse("the folder to unpack into is a link"),
        Ok(_) if fs::read_dir(dir)?.next().is_some() => {
            refuse("the folder to unpack into is not empty")
        }
        Ok(_) => Ok(()),
    }
}

/// The permissions an entry records plus `always`, never setuid, setgid or
/// sticky. Folders always stay open to their owner: deleting what is in one
/// needs that, and undoing or pruning an install deletes it.
///
/// A mode of 0 has no file type either, so it is a zip that recorded no mode;
/// a file closed to everyone still has its type bits.
#[cfg(unix)]
fn permissions(
    entry: &zip::read::ZipFile<'_, impl io::Read>,
    always: u32,
) -> Option<fs::Permissions> {
    use std::os::unix::fs::PermissionsExt;
    let mode = entry.unix_mode().filter(|mode| *mode != 0)?;
    Some(fs::Permissions::from_mode(mode & 0o777 | always))
}

/// The components of an entry's name, or `None` when it could name something
/// outside the target folder on any OS.
///
/// Not `enclosed_name()`: that lets `a/../b` through, and judges backslashes
/// and drive letters by the OS it runs on.
pub(crate) fn safe_parts(name: &str) -> Option<Vec<&str>> {
    // A colon is a drive letter or an NTFS alternate stream.
    if name.starts_with(['/', '\\']) || name.contains(['\0', ':']) {
        return None;
    }
    let parts = name
        .split(['/', '\\'])
        .filter(|part| !part.is_empty() && *part != ".");
    parts
        // Windows drops trailing dots and spaces, so ".. " can mean "..".
        .map(|part| (!part.trim_end_matches(['.', ' ']).is_empty()).then_some(part))
        .collect()
}

pub(crate) fn zip_error(zip: &Path, e: ZipError) -> ToolsError {
    match e {
        ZipError::Io(e) => ToolsError::io(zip)(e),
        e => ToolsError::NotRecognised(format!("{} cannot be unpacked: {e}", zip.display())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn zip_with(path: &Path, build: impl FnOnce(&mut ZipWriter<File>)) {
        let mut w = ZipWriter::new(File::create(path).unwrap());
        build(&mut w);
        w.finish().unwrap();
    }

    fn add(w: &mut ZipWriter<File>, name: &str, mode: u32) {
        w.start_file(name, SimpleFileOptions::default().unix_permissions(mode))
            .unwrap();
        w.write_all(name.as_bytes()).unwrap();
    }

    #[test]
    fn extracts_files_and_folders_as_shipped() {
        let tmp = tempfile::tempdir().unwrap();
        let zip = tmp.path().join("tool.zip");
        zip_with(&zip, |w| {
            add(w, "tool-1.0-lin-x64", 0o755);
            w.add_directory("rules/.git/refs/", SimpleFileOptions::default())
                .unwrap();
            add(w, "rules/.git/config", 0o644);
        });
        let into = tmp.path().join("Ana María").join("out");
        let files = extract(&zip, &into, None).unwrap();
        assert_eq!(
            files,
            [
                PathBuf::from("tool-1.0-lin-x64"),
                ["rules", ".git", "config"].iter().collect()
            ]
        );
        for file in &files {
            let text = std::fs::read_to_string(into.join(file)).unwrap();
            assert_eq!(Path::new(&text), file);
        }
        // An empty folder of a git repository has to survive.
        assert!(into.join("rules/.git/refs").is_dir());
    }

    /// GitHub's archives give every file the time of the commit.
    #[test]
    fn a_recorded_time_is_kept() {
        let tmp = tempfile::tempdir().unwrap();
        let zip = tmp.path().join("rules.zip");
        // The writer refuses to add this field, so it goes in under another
        // ID: its flags, then the seconds since 1970.
        let field = [&[1], &1_100_000_000_u32.to_le_bytes()[..]].concat();
        zip_with(&zip, |w| {
            let mut options = zip::write::FileOptions::<zip::write::ExtendedFileOptions>::default();
            options
                .add_extra_data(0x7a7a, field.clone().into_boxed_slice(), false)
                .unwrap();
            w.start_file("a.yml", options).unwrap();
            add(w, "no time.yml", 0o644);
        });
        let mut bytes = std::fs::read(&zip).unwrap();
        let written = [b"zz\x05\0", &field[..]].concat();
        let mut patched = 0;
        for at in 0..bytes.len() - written.len() {
            if bytes[at..].starts_with(&written) {
                bytes[at..at + 2].copy_from_slice(b"UT");
                patched += 1;
            }
        }
        assert_eq!(patched, 2, "in the entry and in the central directory");
        std::fs::write(&zip, bytes).unwrap();

        let started = SystemTime::now() - Duration::from_secs(60);
        let into = tmp.path().join("out");
        extract(&zip, &into, None).unwrap();
        let modified = |name| into.join(name).metadata().unwrap().modified().unwrap();
        let recorded = SystemTime::UNIX_EPOCH + Duration::from_secs(1_100_000_000);
        assert_eq!(modified("a.yml"), recorded);
        assert!(modified("no time.yml") > started);
    }

    #[test]
    fn extract_refuses_parent_absolute_and_symlink_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let zip = tmp.path().join("bad.zip");
        let into = tmp.path().join("out");
        let refused = |name: &str| {
            match extract(&zip, &into, None) {
                Err(ToolsError::UnsafeEntry(entry)) => assert_eq!(entry, name),
                other => panic!("{name}: {other:?}"),
            }
            assert!(!into.exists(), "{name}: nothing may be written");
        };
        for name in [
            "../evil",
            "rules/../../evil",
            "rules/../evil",
            "..\\evil",
            "rules/.. /evil",
            "/etc/evil",
            "\\evil",
            "\\\\server\\share\\evil",
            "C:/evil",
            "C:evil",
            "file:stream",
            "nul\0byte",
        ] {
            zip_with(&zip, |w| {
                add(w, "good", 0o644);
                add(w, name, 0o644);
            });
            refused(name);
        }
        zip_with(&zip, |w| {
            add(w, "good", 0o644);
            w.add_symlink("link", "../evil", SimpleFileOptions::default())
                .unwrap();
        });
        refused("link");
    }

    #[test]
    fn strip_top_removes_the_one_leading_folder() {
        let tmp = tempfile::tempdir().unwrap();
        let zip = tmp.path().join("rules.zip");
        zip_with(&zip, |w| {
            w.add_directory("rules-main/", SimpleFileOptions::default())
                .unwrap();
            add(w, "rules-main/sigma/rules-main/a.yml", 0o644);
        });
        let into = tmp.path().join("out");
        let files = extract(&zip, &into, Some("rules-main")).unwrap();
        let expected: PathBuf = ["sigma", "rules-main", "a.yml"].iter().collect();
        assert_eq!(files, [expected]);
        assert!(into.join(&files[0]).is_file());
        assert!(!into.join("rules-main").exists());

        zip_with(&zip, |w| add(w, "elsewhere/a.yml", 0o644));
        assert!(matches!(
            extract(&zip, &tmp.path().join("other"), Some("rules-main")),
            Err(ToolsError::NotRecognised(_))
        ));
    }

    #[test]
    fn a_file_that_is_not_a_zip_is_not_recognised() {
        let tmp = tempfile::tempdir().unwrap();
        let zip = tmp.path().join("page.zip");
        std::fs::write(&zip, "<html>").unwrap();
        assert!(matches!(
            extract(&zip, &tmp.path().join("out"), None),
            Err(ToolsError::NotRecognised(_))
        ));
        assert!(matches!(
            extract(
                &tmp.path().join("absent.zip"),
                &tmp.path().join("out"),
                None
            ),
            Err(ToolsError::Io { .. })
        ));
    }

    /// A folder link that needs no special rights: a junction on Windows.
    fn link_folder(link: &Path, target: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
        #[cfg(windows)]
        assert!(std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([link, target])
            .output()
            .unwrap()
            .status
            .success());
    }

    #[test]
    fn a_link_in_or_at_the_destination_is_never_followed() {
        let tmp = tempfile::tempdir().unwrap();
        let zip = tmp.path().join("rules.zip");
        zip_with(&zip, |w| add(w, "rules/a.yml", 0o644));
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(outside.join("rules")).unwrap();
        for sentinel in ["a.yml", "rules/a.yml"] {
            std::fs::write(outside.join(sentinel), "sentinel").unwrap();
        }

        let inside = tmp.path().join("inside");
        std::fs::create_dir(&inside).unwrap();
        link_folder(&inside.join("rules"), &outside);
        let itself = tmp.path().join("itself");
        link_folder(&itself, &outside);
        let empty = tmp.path().join("empty");
        std::fs::create_dir(&empty).unwrap();
        let to_empty = tmp.path().join("to empty");
        link_folder(&to_empty, &empty);

        for into in [&inside, &itself, &to_empty] {
            assert!(
                matches!(extract(&zip, into, None), Err(ToolsError::Io { .. })),
                "{}",
                into.display()
            );
        }
        for sentinel in ["a.yml", "rules/a.yml"] {
            assert_eq!(
                std::fs::read_to_string(outside.join(sentinel)).unwrap(),
                "sentinel"
            );
        }
        assert_eq!(std::fs::read_dir(&empty).unwrap().count(), 0);
    }

    #[test]
    fn only_an_empty_destination_is_unpacked_into() {
        let tmp = tempfile::tempdir().unwrap();
        let zip = tmp.path().join("rules.zip");
        zip_with(&zip, |w| add(w, "a.yml", 0o644));
        let into = tmp.path().join("out");
        std::fs::create_dir(&into).unwrap();
        extract(&zip, &into, None).unwrap();

        std::fs::write(into.join("a.yml"), "mine").unwrap();
        assert!(matches!(
            extract(&zip, &into, None),
            Err(ToolsError::Io { .. })
        ));
        assert_eq!(std::fs::read_to_string(into.join("a.yml")).unwrap(), "mine");
    }

    #[cfg(unix)]
    #[test]
    fn unix_modes_are_kept_without_the_special_bits() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let zip = tmp.path().join("tool.zip");
        let folder = |mode| SimpleFileOptions::default().unix_permissions(mode);
        zip_with(&zip, |w| {
            add(w, "tool", 0o755);
            add(w, "object", 0o444);
            add(w, "special", 0o6755);
            add(w, "closed", 0o000);
            // Listed before what they hold, and closed to their owner.
            w.add_directory("private/", folder(0o1700)).unwrap();
            w.add_directory("sealed/", folder(0o555)).unwrap();
            w.add_directory("sealed/deep/", folder(0o500)).unwrap();
            add(w, "sealed/deep/file", 0o600);
        });
        let into = tmp.path().join("out");
        extract(&zip, &into, None).unwrap();
        let modes = [
            ("tool", 0o755),
            ("object", 0o444),
            ("special", 0o755),
            ("closed", 0o000),
            ("private", 0o700),
            ("sealed", 0o755),
            ("sealed/deep", 0o700),
            ("sealed/deep/file", 0o600),
        ]
        .map(|(name, expected)| {
            let meta = std::fs::metadata(into.join(name)).unwrap();
            (name, meta.permissions().mode() & 0o7777, expected)
        });
        for (name, mode, expected) in modes {
            assert_eq!(mode, expected, "{name}: {mode:o}");
        }
    }

    /// Ruling (install plan, task 2, 2026-12-23): `unix_mode() == Some(0)` has
    /// no file-type bits, so it is no real Unix mode but a zip that recorded
    /// none, and the file gets the default permissions. A file that is really
    /// closed to everyone is `Some(0o100000)`, and stays closed (see above).
    #[cfg(unix)]
    #[test]
    fn a_unix_mode_of_zero_means_none_was_recorded() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::tempdir().unwrap();
        let zip = tmp.path().join("tool.zip");
        zip_with(&zip, |w| add(w, "tool", 0o755));
        // ZipWriter always adds the type bits, so edit the central directory:
        // external attributes (offset 38) with only a DOS bit, the archive one.
        let mut bytes = std::fs::read(&zip).unwrap();
        let entry = bytes.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        bytes[entry + 38..entry + 42].copy_from_slice(&0x20u32.to_le_bytes());
        std::fs::write(&zip, bytes).unwrap();
        let mut archive = ZipArchive::new(File::open(&zip).unwrap()).unwrap();
        assert_eq!(archive.by_index(0).unwrap().unix_mode(), Some(0));

        let into = tmp.path().join("out");
        extract(&zip, &into, None).unwrap();
        let default = tmp.path().join("default");
        std::fs::write(&default, "").unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode();
        assert_eq!(mode(&into.join("tool")), mode(&default));
    }
}
