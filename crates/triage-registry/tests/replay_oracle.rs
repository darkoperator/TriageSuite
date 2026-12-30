//! `replay::replay` against Registry 2026.10.1 on every dirty capture hive:
//! the recovered image must be byte for byte the one
//! `RegistryHive.ProcessTransactionLogs` returns, as recorded (length and
//! SHA-256) by the fixture generator.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use triage_registry::replay::{replay, LogFile};
use triage_testkit::{captures, skip_if_missing};

const SWEEP: &[&str] = &["DESKTOP-OA8SHHC", "STDC1", "STCL1"];

fn tsv() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../private/fixtures/registry-replay/replay-sha256.tsv")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn replay_matches_registry_2026_10_byte_for_byte() {
    let tsv = tsv();
    if skip_if_missing(&tsv, "Registry 2026.10.1 replay oracle")
        || skip_if_missing(&captures::root(), "test captures")
    {
        return;
    }
    let text = std::fs::read_to_string(&tsv).expect("read the oracle TSV");
    let mut checked = 0;
    let mut swept = 0;
    for c in captures::available() {
        if !captures::in_sweep(&c.host, SWEEP) {
            continue;
        }
        swept += 1;
        for line in text.lines().filter(|l| !l.is_empty()) {
            let cols: Vec<&str> = line.split('\t').collect();
            let [host, rel, length, sha256] = cols[..] else {
                panic!("malformed oracle row {line:?}");
            };
            if !host.starts_with(c.host.as_str()) {
                continue;
            }
            let primary_path = c.path.join(rel);
            let primary = std::fs::read(&primary_path)
                .unwrap_or_else(|e| panic!("{}: {e}", primary_path.display()));
            let mut names = Vec::new();
            let mut logs = Vec::new();
            for ext in ["LOG1", "LOG2"] {
                let path = PathBuf::from(format!("{}.{ext}", primary_path.display()));
                if let Ok(bytes) = std::fs::read(&path) {
                    names.push(path.display().to_string());
                    logs.push(bytes);
                }
            }
            let files: Vec<LogFile<'_>> = names
                .iter()
                .zip(&logs)
                .map(|(name, bytes)| LogFile { name, bytes })
                .collect();

            let r = replay(&primary, &files);
            assert!(r.recovered, "{host} {rel}: not recovered: {:?}", r.messages);
            let length: usize = length.parse().expect("length column");
            assert_eq!(r.image.len(), length, "{host} {rel}: recovered length");
            assert_eq!(
                hex(&Sha256::digest(&r.image)),
                sha256,
                "{host} {rel}: recovered image differs from Registry 2026.10.1"
            );
            checked += 1;
        }
    }
    eprintln!("{checked} hives matched Registry 2026.10.1");
    // TRIAGE_CAPTURE_HOSTS may select no host this sweep covers; then
    // nothing was expected to run.
    assert!(checked > 0 || swept == 0, "no oracle row ran");
}
