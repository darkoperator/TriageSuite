//! Files as the report names them: by the label of their collection and the
//! path in it. Where the examiner keeps the evidence is nobody's business.

use crate::event::SourcePath;
use crate::{CaptureRoot, Host};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// The same roots with labels that say nothing of their folder, and none
/// twice.
pub(super) fn labelled(roots: &[CaptureRoot]) -> Vec<CaptureRoot> {
    let mut taken = HashSet::new();
    let own = roots.iter().map(|root| {
        let mut parts = root.label.rsplit(['/', '\\']);
        let last = parts.find(|part| !part.trim().is_empty());
        let label = last.unwrap_or("collection").to_owned();
        let mut all = (2..).map(|number| format!("{label} ({number})"));
        let mut free = label.clone();
        while !taken.insert(free.to_lowercase()) {
            free = all.next().unwrap_or_default();
        }
        CaptureRoot {
            label: free,
            root: root.root.clone(),
        }
    });
    own.collect()
}

/// Rewrites every path that `hosts` hold, and those within error texts.
pub(super) fn relabel(hosts: &mut [Host], roots: &[CaptureRoot]) {
    let names = Names::new(roots);
    // The events of a log share its path.
    let mut known: HashMap<*const u8, (SourcePath, SourcePath)> = HashMap::new();
    for host in hosts {
        for e in &mut host.events {
            let own = std::ptr::from_ref::<Path>(&e.file).cast::<u8>();
            let new = known.entry(own).or_insert_with(|| {
                let path: &Path = &names.path(&e.file);
                // The old one stays, so that its address is not used again.
                (path.into(), e.file.clone())
            });
            e.file = new.0.clone();
        }
        for run in &mut host.prefetch {
            run.file = names.path(&run.file);
        }
        for c in &mut host.coverage {
            c.file = names.path(&c.file);
            let skipped = &mut c.skipped;
            let texts = [&mut c.error, &mut skipped.stopped, &mut skipped.unrefined];
            for text in texts.into_iter().flatten() {
                *text = names.text(text);
            }
        }
    }
}

struct Names<'a> {
    /// The longest first, so that a root inside another is found.
    roots: Vec<&'a CaptureRoot>,
}

impl Names<'_> {
    fn new(roots: &[CaptureRoot]) -> Names<'_> {
        let mut roots: Vec<&CaptureRoot> = roots.iter().collect();
        roots.sort_by_key(|root| std::cmp::Reverse(root.root.as_os_str().len()));
        Names { roots }
    }

    fn path(&self, path: &Path) -> PathBuf {
        let inside = |root: &&CaptureRoot| {
            let rest = path.strip_prefix(&root.root).ok()?;
            let mut text = root.label.clone();
            for part in rest.components() {
                text.push('/');
                text += &part.as_os_str().to_string_lossy();
            }
            Some(PathBuf::from(text))
        };
        let found = self.roots.iter().find_map(inside);
        found.unwrap_or_else(|| path.file_name().unwrap_or_default().into())
    }

    fn text(&self, text: &str) -> String {
        let mut text = text.to_owned();
        for root in &self.roots {
            let path = root.root.display().to_string();
            let path = path.trim_end_matches(['/', '\\']);
            // `.` is no secret, and part of other words.
            if path.len() > 2 {
                text = text.replace(path, &root.label);
                text = text.replace(&path.escape_debug().to_string(), &root.label);
            }
        }
        text
    }
}
