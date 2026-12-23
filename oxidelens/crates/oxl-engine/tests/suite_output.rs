//! What the engine makes of IISTriage's detections in the output of the real
//! TriageSuite, built from this checkout. The other tests load runs
//! `oxl_fixtures` writes by hand, which can only be as right as the hand
//! that wrote them: both defects these cases cover passed there.

mod common;

use common::{analyst, n};
use oxl_engine::attention::{attention, CheckState};
use oxl_engine::{load_run, sources, Case, LoadReport};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::OnceLock;
use triage_testkit::synthetic::write_collection;

/// The second request matches `MARKER_RULE` alone, and no built-in rule.
const LOG: &str = "#Software: Microsoft Internet Information Services 10.0\n\
#Fields: date time c-ip cs-method cs-uri-stem sc-status\n\
2026-12-02 10:00:00 192.0.2.10 GET /index.htm 200\n\
2026-12-02 10:00:01 192.0.2.11 GET /zz-marker-page 200\n";
const MARKER_RULE: &str = "title: Marker page\nid: marker\nlevel: high\n\
logsource:\n  category: webserver\n\
detection:\n  sel:\n    cs-uri-stem|contains: zz-marker\n  condition: sel\n";

/// The suite's binary. The suite is a workspace of its own, so cargo does
/// not build it for this one's tests; it needs no DuckDB, and once built this
/// costs a second.
fn suite() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../Cargo.toml");
        let output = Command::new(env!("CARGO"))
            .args(["build", "--locked", "-p", "triage-orchestrator"])
            .args(["--bin", "TriageSuite", "--message-format", "json"])
            .arg("--manifest-path")
            .arg(manifest)
            .output()
            .expect("start cargo");
        assert!(
            output.status.success(),
            "TriageSuite did not build: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|m| m["target"]["name"] == "TriageSuite")
            .find_map(|m| m["executable"].as_str().map(PathBuf::from))
            .expect("cargo names the binary it built")
    })
}

/// The one artifact in a collection.
#[derive(Clone, Copy)]
enum Holds {
    Nothing,
    IisLog,
    /// A Recycle Bin record: output of another tool than IISTriage.
    Recycled,
}

/// A version 2 `$I` file: the version, the deleted file's size, when it was
/// deleted (FILETIME) and its path, counted in UTF-16 units.
fn recycled() -> Vec<u8> {
    let path: Vec<u16> = "C:\\Temp\\a.txt\0".encode_utf16().collect();
    let mut bytes = Vec::new();
    for field in [2_u64, 5, 134_100_000_000_000_000] {
        bytes.extend(field.to_le_bytes());
    }
    bytes.extend(u32::try_from(path.len()).unwrap().to_le_bytes());
    bytes.extend(path.iter().flat_map(|unit| unit.to_le_bytes()));
    bytes
}

/// A directory of synthetic collections, the runs over them and a case.
struct Lab {
    dir: tempfile::TempDir,
    case: Case,
    runs: usize,
}

impl Lab {
    fn new() -> Lab {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("marker.yml"), MARKER_RULE).unwrap();
        std::fs::write(
            dir.path().join("marker.toml"),
            "[iis.detections]\nbuiltin = false\nrules = [\"marker.yml\"]\n",
        )
        .unwrap();
        let case = oxl_fixtures::new_case(dir.path());
        Lab { dir, case, runs: 0 }
    }

    /// Run the suite over a collection of each of `hosts` (its name and the
    /// artifact in it) and load what it wrote.
    fn run(&mut self, hosts: &[(&str, Holds)], extra: &[&str]) -> oxl_engine::Result<LoadReport> {
        self.runs += 1;
        let base = self.dir.path().join(format!("run{}", self.runs));
        for (host, holds) in hosts {
            let collection = base.join("in").join(format!("Collection-{host}"));
            write_collection(&collection, host);
            let drive = collection.join("uploads/auto/C%3A");
            let (folder, name, bytes) = match holds {
                Holds::Nothing => continue,
                Holds::IisLog => (
                    drive.join("inetpub/logs/LogFiles/W3SVC1"),
                    "u_ex261202.log",
                    LOG.as_bytes().to_vec(),
                ),
                Holds::Recycled => (
                    drive.join("$Recycle.Bin/S-1-5-21-1-2-3-1001"),
                    "$IABCDEF.txt",
                    recycled(),
                ),
            };
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join(name), bytes).unwrap();
        }
        let output = triage_testkit::suite::command(suite())
            .current_dir(self.dir.path())
            .args(["run", "--no-validate", "--no-progress", "--csv"])
            .args(["--only", "iis,rb", "--skip", "hayabusa,takajo"])
            .arg(base.join("in"))
            .arg("--out")
            .arg(base.join("out"))
            .args(extra)
            .output()
            .expect("start TriageSuite");
        assert!(output.status.success(), "{output:?}");
        load_run(&mut self.case, &base.join("out"), &analyst())
    }

    /// The state of the web detections check and its findings' text.
    fn check(&self) -> (CheckState, Vec<String>) {
        let run = attention(&self.case, "UTC", &AtomicBool::new(false))
            .unwrap()
            .into_iter()
            .find(|r| r.check == "web_detections")
            .unwrap();
        (
            run.state,
            run.findings.into_iter().map(|f| f.text).collect(),
        )
    }

    fn detections(&self) -> i64 {
        n(&self.case, "SELECT count(*) FROM iistriage_detections")
    }
}

const WITH_MARKER: &[&str] = &["--config", "marker.toml"];

#[test]
fn a_real_rescan_without_hits_replaces_the_earlier_ones() {
    let mut lab = Lab::new();
    lab.run(&[("WS01", Holds::IisLog)], WITH_MARKER).unwrap();
    assert_eq!(lab.detections(), 1);
    let (state, texts) = lab.check();
    assert_eq!(state, CheckState::Ran);
    assert!(texts.len() == 1 && texts[0].contains("Marker page"));

    // The built-in rules alone, which match nothing in the log.
    let report = lab
        .run(&[("WS01", Holds::IisLog)], &["--detections-only"])
        .unwrap();
    assert!(report.relations.is_empty(), "{:?}", report.relations);
    let replaced: Vec<&str> = report
        .superseded
        .iter()
        .map(|s| s.relation.as_str())
        .collect();
    assert_eq!(
        replaced,
        ["iistriage_detections", "iistriage_detections_summary"]
    );
    assert_eq!(lab.detections(), 0);
    assert_eq!(lab.check(), (CheckState::Ran, vec![]));
    assert_eq!(n(&lab.case, "SELECT count(*) FROM iistriage_access"), 2);
}

#[test]
fn a_real_run_without_iis_logs_is_no_detection_result() {
    // Alone, it is an empty run like any other.
    let mut lab = Lab::new();
    let refused = lab.run(&[("WS01", Holds::Nothing)], &[]).unwrap_err();
    assert_eq!(refused.code(), "invalid", "{refused}");
    assert!(sources(&lab.case).unwrap().is_empty());

    // Beside a host whose output loads, it takes nothing back.
    lab.run(&[("WS01", Holds::IisLog)], WITH_MARKER).unwrap();
    let report = lab
        .run(
            &[("WS01", Holds::Nothing), ("WS02", Holds::IisLog)],
            WITH_MARKER,
        )
        .unwrap();
    assert!(report.superseded.is_empty(), "{:?}", report.superseded);
    assert_eq!(lab.detections(), 2);
    let (_, texts) = lab.check();
    assert!(texts.iter().any(|t| t.contains("WS01")), "{texts:?}");

    // A workstation whose only output is another tool's loads, and is not
    // reported as looked at and clean.
    let mut lab = Lab::new();
    lab.run(&[("WS01", Holds::Recycled)], &[]).unwrap();
    let reason = "no IIS log was read".to_string();
    assert_eq!(lab.check(), (CheckState::NotRun { reason }, vec![]));
}
