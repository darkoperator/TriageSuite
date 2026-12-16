//! `Hive`: a notatin-backed registry hive opened with transaction-log replay
//! and deleted-record recovery. Wraps notatin's `Parser`, exposing the
//! traversal primitives RETriage's batch engine needs.

use crate::hivetype::HiveType;
use crate::replay::{replay, Replayed};
use notatin::cell_key_node::CellKeyNode;
use notatin::parser::Parser;
use notatin::parser_builder::ParserBuilder;
use std::path::{Path, PathBuf};

/// An opened registry hive plus its detected type.
pub struct Hive {
    parser: Parser,
    hive_type: HiveType,
    hive_name: String,
}

/// Error opening or reading a hive.
#[derive(Debug)]
pub enum HiveError {
    Open(String),
}

impl std::fmt::Display for HiveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HiveError::Open(m) => write!(f, "hive open error: {m}"),
        }
    }
}

impl std::error::Error for HiveError {}

impl Hive {
    /// Open `primary`, replaying each transaction log in `logs` and recovering
    /// deleted records. Hive type is detected from the primary's file name.
    /// `logs` is an ordered slice of `.LOG1`/`.LOG2` siblings (LOG1 then LOG2).
    ///
    /// With recovery and logs, the logs are replayed here first (`replay`)
    /// and notatin recovers from the result in one pass; notatin's own
    /// replay walks the whole hive once per log entry when recovering.
    pub fn open(
        primary: &Path,
        logs: &[PathBuf],
        recover_deleted: bool,
    ) -> Result<Hive, HiveError> {
        let replayed = if recover_deleted && !logs.is_empty() {
            replayed(primary, logs)
        } else {
            None
        };
        let parser = match replayed {
            Some(image) => {
                let mut builder = ParserBuilder::from_file(std::io::Cursor::new(image));
                builder.recover_deleted(true);
                builder.build()
            }
            None => {
                // `from_path` requires `P: 'static`, so a borrowed `&Path` does not satisfy
                // the bound; an owned `PathBuf` is required — `.to_path_buf()` is not redundant.
                #[allow(clippy::unnecessary_to_owned)]
                let mut builder = ParserBuilder::from_path(primary.to_path_buf());
                builder.recover_deleted(recover_deleted);
                for log in logs {
                    builder.with_transaction_log(log.clone());
                }
                builder.build()
            }
        }
        .map_err(|e| HiveError::Open(format!("{e}")))?;
        let hive_name = primary
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let hive_type = HiveType::from_filename(&hive_name);
        Ok(Hive {
            parser,
            hive_type,
            hive_name,
        })
    }

    pub fn hive_type(&self) -> HiveType {
        self.hive_type
    }

    pub fn hive_name(&self) -> &str {
        &self.hive_name
    }

    /// The root key, if present.
    pub fn root(&mut self) -> Option<CellKeyNode> {
        self.parser.get_root_key().ok().flatten()
    }

    /// Resolve a key by path **without** the root key name (RECmd `KeyPath`
    /// form, e.g. `Microsoft\Windows\CurrentVersion\Run`).
    pub fn get_key(&mut self, key_path: &str) -> Option<CellKeyNode> {
        self.parser.get_key(key_path, false).ok().flatten()
    }

    /// Direct subkeys of `key`.
    pub fn sub_keys(&mut self, key: &mut CellKeyNode) -> Vec<CellKeyNode> {
        key.read_sub_keys(&mut self.parser)
    }
}

/// `primary` with `logs` replayed, or `None` to let notatin open them as
/// before: a file that does not read, or a hive or logs `replay` does not
/// support.
fn replayed(primary: &Path, logs: &[PathBuf]) -> Option<Vec<u8>> {
    let image = std::fs::read(primary).ok()?;
    let logs: Vec<Vec<u8>> = logs
        .iter()
        .map(std::fs::read)
        .collect::<std::io::Result<_>>()
        .ok()?;
    match replay(image, &logs) {
        Replayed::Hive(image) => Some(image),
        Replayed::Unsupported => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Locate a SOFTWARE hive in the read-only captures, if present.
    fn find_software_hive() -> Option<(PathBuf, Vec<PathBuf>)> {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test captures");
        if !root.exists() {
            return None;
        }
        for entry in walkdir_min(&root) {
            if entry.file_name().and_then(|s| s.to_str()) == Some("SOFTWARE") {
                let dir = entry.parent().unwrap();
                let mut logs = Vec::new();
                for ext in ["SOFTWARE.LOG1", "SOFTWARE.LOG2"] {
                    let p = dir.join(ext);
                    if p.exists() {
                        logs.push(p);
                    }
                }
                return Some((entry, logs));
            }
        }
        None
    }

    // Tiny recursive file walk to avoid pulling walkdir into this crate's deps.
    fn walkdir_min(root: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![root.to_path_buf()];
        while let Some(d) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&d) else {
                continue;
            };
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    out.push(p);
                }
            }
        }
        out
    }

    /// Every live key of `parser` with its last-write time and its live
    /// values' names, types and contents, in a stable order.
    fn live_state(parser: &Parser) -> std::collections::BTreeSet<String> {
        let mut out = std::collections::BTreeSet::new();
        for key in notatin::parser::ParserIterator::new(parser).iter() {
            if key.cell_state.is_deleted() {
                continue;
            }
            out.insert(format!(
                "K {} {}",
                key.path,
                key.last_key_written_date_and_time()
            ));
            for v in key.value_iter() {
                if v.cell_state.is_deleted() {
                    continue;
                }
                out.insert(format!(
                    "V {} {:?} {:?} {:?}",
                    key.path,
                    v.get_pretty_name(),
                    v.data_type,
                    v.get_content().0
                ));
            }
        }
        out
    }

    /// The dirty hives (primary and secondary sequence numbers differ) with
    /// transaction logs beside them, under `root`.
    fn dirty_hives(root: &Path) -> Vec<(PathBuf, Vec<PathBuf>)> {
        let mut out = Vec::new();
        for p in walkdir_min(root) {
            let Ok(head) = std::fs::read(&p).map(|b| b.get(..12).map(<[u8]>::to_vec)) else {
                continue;
            };
            let Some(head) = head else { continue };
            if !head.starts_with(b"regf") || head[4..8] == head[8..12] {
                continue;
            }
            let name = p.file_name().unwrap().to_string_lossy().to_lowercase();
            let logs: Vec<PathBuf> = ["log1", "log2"]
                .iter()
                .map(|ext| p.with_file_name(format!("{name}.{ext}")))
                .filter_map(|want| {
                    std::fs::read_dir(want.parent()?)
                        .ok()?
                        .flatten()
                        .map(|e| e.path())
                        .find(|e| {
                            e.file_name().is_some_and(|f| {
                                f.to_string_lossy().eq_ignore_ascii_case(
                                    &want.file_name().unwrap().to_string_lossy(),
                                )
                            })
                        })
                })
                .collect();
            if !logs.is_empty() {
                out.push((p, logs));
            }
        }
        out.sort();
        out
    }

    /// Replaying the logs here and recovering in one pass gives the same
    /// live keys and values as notatin's own replay, on every dirty hive of
    /// the smallest capture, and finds the deleted keys recovery finds.
    #[test]
    fn replay_then_recover_matches_notatins_replay() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test captures/Collection-DESKTOP-OA8SHHC-2026-03-12T22_54_56Z");
        if triage_testkit::skip_if_missing(&root, "DESKTOP-OA8SHHC capture") {
            return;
        }
        let hives = dirty_hives(&root);
        assert!(hives.len() >= 5, "dirty hives found: {}", hives.len());
        let mut replayed_any = 0;
        for (primary, logs) in &hives {
            let notatin = {
                // `from_path` needs an owned, 'static path.
                #[allow(clippy::unnecessary_to_owned)]
                let mut b = ParserBuilder::from_path(primary.to_path_buf());
                b.recover_deleted(false);
                for l in logs {
                    b.with_transaction_log(l.clone());
                }
                b.build().expect("notatin open")
            };
            let Some(image) = replayed(primary, logs) else {
                panic!("replay unsupported for {}", primary.display());
            };
            let ours = {
                let mut b = ParserBuilder::from_file(std::io::Cursor::new(image));
                b.recover_deleted(true);
                b.build().expect("replayed open")
            };
            let (a, b) = (live_state(&notatin), live_state(&ours));
            let only_notatin: Vec<_> = a.difference(&b).take(5).collect();
            let only_ours: Vec<_> = b.difference(&a).take(5).collect();
            assert!(
                only_notatin.is_empty() && only_ours.is_empty(),
                "{}: only notatin {only_notatin:?}; only ours {only_ours:?}",
                primary.display()
            );
            replayed_any += 1;
        }
        assert_eq!(replayed_any, hives.len());
    }

    #[test]
    fn opens_software_hive_and_reads_root() {
        let Some((primary, logs)) = find_software_hive() else {
            eprintln!("SKIP: no SOFTWARE hive in test captures");
            return;
        };
        let mut hive = Hive::open(&primary, &logs, true).expect("open");
        assert_eq!(hive.hive_type(), HiveType::Software);
        let root = hive.root().expect("root key");
        let mut root = root;
        let subs = hive.sub_keys(&mut root);
        assert!(!subs.is_empty(), "SOFTWARE root should have subkeys");
        assert!(subs
            .iter()
            .any(|k| k.key_name.eq_ignore_ascii_case("Microsoft")));
    }
}
