//! `skill install` and `skill show`: the investigation skill that ships
//! with the tool, compiled in from `oxidelens/skills/` (ruling S12). Neither
//! reads a case, and neither is ever sent to the app (ruling S3).
//!
//! What goes where in a reply. The skill's own text and its file names are
//! the tool's, fixed at build time, so they sit outside the wrapper. The
//! folder the caller named is the caller's text and goes inside it.

use super::Reply;
use crate::envelope::wrap;
use oxl_engine::{EngineError, Result};
use serde_json::json;
use std::path::{Path, PathBuf};

/// The skill's folder name, and its `name` in `SKILL.md`.
pub const SKILL_NAME: &str = "investigating-with-oxidelens";

/// Every file of the skill: its path under the skill's folder (`/`
/// separated), and its text.
pub const FILES: &[(&str, &str)] = &[
    (
        "SKILL.md",
        include_str!("../../../../skills/investigating-with-oxidelens/SKILL.md"),
    ),
    (
        "references/workflow.md",
        include_str!("../../../../skills/investigating-with-oxidelens/references/workflow.md"),
    ),
    (
        "references/rules.md",
        include_str!("../../../../skills/investigating-with-oxidelens/references/rules.md"),
    ),
    (
        "references/cli.md",
        include_str!("../../../../skills/investigating-with-oxidelens/references/cli.md"),
    ),
    (
        "references/timestamp-semantics.md",
        include_str!(
            "../../../../skills/investigating-with-oxidelens/references/timestamp-semantics.md"
        ),
    ),
    (
        "references/report-template.md",
        include_str!(
            "../../../../skills/investigating-with-oxidelens/references/report-template.md"
        ),
    ),
];

/// `skill show`: the skill's `SKILL.md`, and the names of its files.
pub fn show() -> Reply {
    let files: Vec<&str> = FILES.iter().map(|(path, _)| *path).collect();
    Reply::new(json!({
        "name": SKILL_NAME,
        "skill_md": FILES[0].1,
        "files": files,
    }))
}

/// How a file of the skill stands against what is on disk.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    Missing,
    Same,
    Differs,
}

/// Whether `meta` is a link: a symbolic link, or on Windows any reparse
/// point (a junction among them). Never followed: what a link names is not
/// the skill's folder.
fn is_link(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT
        if meta.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

/// `path`'s own metadata, never its target's; `None` when nothing is there.
/// `Refused` for a link, even one that points nowhere.
fn own_metadata(path: &Path, shown: &str) -> Result<Option<std::fs::Metadata>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if is_link(&meta) => Err(EngineError::Refused(format!(
            "{shown} is a link; the skill is never written through a link, so nothing was written"
        ))),
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn standing(path: &Path, name: &str, text: &str) -> Result<Standing> {
    let Some(meta) = own_metadata(path, name)? else {
        return Ok(Standing::Missing);
    };
    // A folder, or a file of another size, differs without being read.
    if !meta.is_file() || meta.len() != text.len() as u64 {
        return Ok(Standing::Differs);
    }
    let on_disk = std::fs::read(path)?;
    Ok(if on_disk == text.as_bytes() {
        Standing::Same
    } else {
        Standing::Differs
    })
}

/// How many temporary names are tried before giving up.
const TEMP_ATTEMPTS: usize = 16;

/// A name part that differs on every call: the process, a counter, the clock.
fn unique_suffix() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    format!(
        "{}.{}.{nanos}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

/// Write `text` to `path` through a new file beside it, renamed into place,
/// so a half-written skill file is never left and nothing at `path` is
/// opened for writing.
fn write_beside(path: &Path, text: &str) -> Result<()> {
    write_beside_named(path, text, unique_suffix)
}

/// `write_beside`, with the temporary names' unique part from `suffix`. A
/// name already taken is skipped and left alone (up to `TEMP_ATTEMPTS`
/// names); only a file this call created is ever removed.
fn write_beside_named(path: &Path, text: &str, mut suffix: impl FnMut() -> String) -> Result<()> {
    use std::io::Write;
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("skill");
    for _ in 0..TEMP_ATTEMPTS {
        let temp = path.with_file_name(format!(".{file_name}.{}.tmp", suffix()));
        let mut file = match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
        {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        };
        let written = file
            .write_all(text.as_bytes())
            .and_then(|()| file.sync_all())
            .and_then(|()| {
                drop(file);
                std::fs::rename(&temp, path)
            });
        if let Err(e) = written {
            // This call made `temp`, so it is this call's to remove; the
            // error returned is the one that matters.
            let _ = std::fs::remove_file(&temp);
            return Err(e.into());
        }
        return Ok(());
    }
    Err(EngineError::Io(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!("no unused temporary name beside {file_name} after {TEMP_ATTEMPTS} tries"),
    )))
}

/// `skill install --dir <dir> [--force]`: write the skill to
/// `<dir>/investigating-with-oxidelens/`. A file already there that
/// differs from the skill's is refused, before any file is written, unless
/// `force`; a file that is the same is left alone.
pub fn install(dir: &Path, force: bool) -> Result<Reply> {
    let root: PathBuf = dir.join(SKILL_NAME);
    // The skill's folders are never links, whatever --force says.
    own_metadata(&root, SKILL_NAME)?;
    own_metadata(&root.join("references"), "references")?;
    let mut planned = Vec::with_capacity(FILES.len());
    for (name, text) in FILES {
        let path = name.split('/').fold(root.clone(), |p, part| p.join(part));
        planned.push((*name, *text, standing(&path, name, text)?, path));
    }
    let differing: Vec<&str> = planned
        .iter()
        .filter(|(_, _, s, _)| *s == Standing::Differs)
        .map(|(name, ..)| *name)
        .collect();
    if !differing.is_empty() && !force {
        return Err(EngineError::Refused(format!(
            "{} of the skill's files already exist here and differ: {}; nothing was written. \
             --force replaces them",
            differing.len(),
            differing.join(", ")
        )));
    }
    let mut files = Vec::with_capacity(planned.len());
    let (mut written, mut unchanged) = (0, 0);
    for (name, text, standing, path) in planned {
        let state = match standing {
            Standing::Same => {
                unchanged += 1;
                "unchanged"
            }
            Standing::Missing | Standing::Differs => {
                if let Some(parent) = path.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                write_beside(&path, text)?;
                written += 1;
                if standing == Standing::Missing {
                    "written"
                } else {
                    "replaced"
                }
            }
        };
        files.push(json!({"path": name, "state": state}));
    }
    Ok(Reply::new(json!({
        "skill": SKILL_NAME,
        "written": written,
        "unchanged": unchanged,
        "files": files,
        "untrusted": wrap(&json!({"dir": root.to_string_lossy()})),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_at_the_temporary_name_survives() {
        let d = std::env::temp_dir().join(format!("oxl-skill-{}", unique_suffix()));
        std::fs::create_dir_all(&d).unwrap();
        let target = d.join("SKILL.md");
        let taken = d.join(".SKILL.md.a.tmp");
        std::fs::write(&taken, "not the skill's").unwrap();
        let mut names = ["a", "b"].into_iter().map(String::from);
        write_beside_named(&target, "new", || names.next().unwrap()).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "new");
        assert_eq!(std::fs::read_to_string(&taken).unwrap(), "not the skill's");
        assert!(
            !d.join(".SKILL.md.b.tmp").exists(),
            "its own temp is renamed away"
        );

        // Every name taken: bounded, an error, and nothing of the others touched.
        std::fs::remove_file(&target).unwrap();
        let e = write_beside_named(&target, "new", || "a".to_string()).unwrap_err();
        assert!(matches!(e, EngineError::Io(_)), "{e:?}");
        assert!(!target.exists());
        assert_eq!(std::fs::read_to_string(&taken).unwrap(), "not the skill's");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn temporary_names_differ_per_call() {
        assert_ne!(unique_suffix(), unique_suffix());
    }
}
