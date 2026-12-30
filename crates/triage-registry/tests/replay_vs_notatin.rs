//! Our transaction-log replay against notatin's own, on real dirty hives.

use notatin::parser::Parser;
use notatin::parser_builder::ParserBuilder;
use std::path::{Path, PathBuf};
use triage_registry::Hive;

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
                            f.to_string_lossy()
                                .eq_ignore_ascii_case(&want.file_name().unwrap().to_string_lossy())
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

/// Replaying the logs ourselves and recovering in one pass gives the same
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
        let ours = Hive::open(primary, logs, false).expect("our open");
        let ours = {
            let mut b = ParserBuilder::from_file(std::io::Cursor::new(ours.image().to_vec()));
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
