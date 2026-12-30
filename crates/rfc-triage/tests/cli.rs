use assert_cmd::Command;
use std::path::{Path, PathBuf};

fn cmd() -> Command {
    Command::cargo_bin("RecentFileCacheTriage").unwrap()
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../private/fixtures/recentfilecacheparser")
        .join(name)
}

/// True when the committed RecentFileCacheParser fixtures are not checked
/// out and skipping is allowed (`skip_if_missing`; a checkout without
/// `private/` has none).
fn fixtures_missing() -> bool {
    triage_testkit::skip_if_missing(&fixture(""), "RecentFileCacheParser fixtures")
}

fn csv_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for path in entries.flatten().map(|e| e.path()) {
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "csv") {
                out.push(path);
            }
        }
    }
    out
}

#[test]
fn not_a_recentfilecache_is_reported_corrupt() {
    if fixtures_missing() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let cap = tmp.path().join("Windows/AppCompat/Programs");
    std::fs::create_dir_all(&cap).unwrap();
    std::fs::copy(
        fixture("NotARecentFileCache.bcf"),
        cap.join("RecentFileCache.bcf"),
    )
    .unwrap();
    let out = tmp.path().join("out");
    let assert = cmd()
        .arg("-d")
        .arg(tmp.path().join("Windows"))
        .arg("--csv")
        .arg(&out)
        .assert();
    let output = assert.get_output();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Corrupt: 1"), "{stderr}");
    let rows: usize = csv_files(&out)
        .iter()
        .map(|f| std::fs::read_to_string(f).unwrap().lines().skip(1).count())
        .sum();
    assert_eq!(rows, 0, "{stderr}");
}

#[test]
fn directory_mode_finds_recentfilecache_bcf() {
    if fixtures_missing() {
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let cap = tmp.path().join("C/Windows/AppCompat/Programs");
    std::fs::create_dir_all(&cap).unwrap();
    std::fs::copy(
        fixture("RecentFileCache.bcf"),
        cap.join("RecentFileCache.bcf"),
    )
    .unwrap();
    std::fs::write(cap.join("unrelated.bcf"), b"not this one").unwrap();
    let out = tmp.path().join("out");
    cmd()
        .arg("-d")
        .arg(tmp.path().join("C"))
        .arg("--csv")
        .arg(&out)
        .arg("-q")
        .assert()
        .code(0);
    let files = csv_files(&out);
    assert_eq!(files.len(), 1, "{files:?}");
    assert!(files[0]
        .to_string_lossy()
        .ends_with("RecentFileCacheTriage_Output.csv"));
    let text = std::fs::read_to_string(&files[0]).unwrap();
    assert!(
        text.starts_with("SourceFile,SourceCreated,SourceModified,SourceAccessed,Filename"),
        "{text}"
    );
    assert_eq!(text.lines().count(), 7, "{text}");
    assert!(text.contains(r"c:\windows\bcuninstall.exe"), "{text}");
}
