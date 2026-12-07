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

/// Write `text` to `path` through a new file beside it, renamed into place,
/// so a half-written skill file is never left and nothing at `path` is
/// opened for writing.
fn write_beside(path: &Path, text: &str) -> Result<()> {
    use std::io::Write;
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("skill");
    let temp = path.with_file_name(format!(".{file_name}.{}.tmp", std::process::id()));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .and_then(|mut f| f.write_all(text.as_bytes()).and_then(|()| f.sync_all()))
        .and_then(|()| std::fs::rename(&temp, path));
    if written.is_err() {
        // Best effort: the error below is the one that matters.
        let _ = std::fs::remove_file(&temp);
    }
    Ok(written?)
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
