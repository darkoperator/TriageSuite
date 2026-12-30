use assert_cmd::Command;
use std::path::{Path, PathBuf};

fn cmd() -> Command {
    Command::cargo_bin("PcaTriage").unwrap()
}

fn find(root: &Path, suffix: &str) -> PathBuf {
    std::fs::read_dir(root)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.to_string_lossy().ends_with(suffix))
        .unwrap_or_else(|| panic!("no *{suffix} in {}", root.display()))
}

#[test]
fn parses_both_pca_files_into_two_datasets() {
    let tmp = tempfile::tempdir().unwrap();
    let pca = tmp.path().join("Windows/appcompat/pca");
    std::fs::create_dir_all(&pca).unwrap();
    std::fs::write(
        pca.join("PcaAppLaunchDic.txt"),
        "C:\\Tools\\a.exe|2026-02-08 14:40:06.100\r\n",
    )
    .unwrap();
    let db: Vec<u8> = "2026-02-08 14:41:02.756|3|\\a.exe|d|v|1.0|0006abc|msg\n"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    std::fs::write(pca.join("PcaGeneralDb0.txt"), db).unwrap();
    let out = tmp.path().join("out");
    cmd()
        .arg("-d")
        .arg(tmp.path())
        .arg("--csv")
        .arg(&out)
        .arg("-q")
        .assert()
        .code(0);

    let launch = std::fs::read_to_string(find(&out, "PcaTriage_Output.csv")).unwrap();
    assert!(launch.starts_with("Path,LastRun,SourceFile"), "{launch}");
    assert!(launch.contains("2026-02-08T14:40:06.1000000Z"), "{launch}");
    let general = std::fs::read_to_string(find(&out, "PcaTriage_Output_GeneralDb.csv")).unwrap();
    assert!(
        general.starts_with("RunTime,RunStatus,Path,Description,Vendor,FileVersion,ProgramId,ExitMessage,SourceFile"),
        "{general}"
    );
    assert!(
        general.contains(",3,\\a.exe,d,v,1.0,0006abc,msg,"),
        "{general}"
    );
}

#[test]
fn empty_pca_file_is_unsupported_not_corrupt() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(tmp.path().join("PcaGeneralDb1.txt"), b"").unwrap();
    std::fs::write(
        tmp.path().join("PcaAppLaunchDic.txt"),
        "C:\\a.exe|2026-02-08 14:40:06.100\r\n",
    )
    .unwrap();
    let out = tmp.path().join("out");
    let assert = cmd()
        .arg("-d")
        .arg(tmp.path())
        .arg("--csv")
        .arg(&out)
        .assert();
    let output = assert.get_output();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let text = String::from_utf8_lossy(&output.stdout).to_lowercase()
        + &String::from_utf8_lossy(&output.stderr).to_lowercase();
    assert!(!text.contains("corrupt: 1"), "{text}");
}

#[test]
fn real_lab_pca_files_parse_when_captures_are_present() {
    let captures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../test captures");
    if triage_testkit::skip_if_missing(&captures, "test captures") {
        return;
    }
    let out = tempfile::tempdir().unwrap();
    cmd()
        .arg("-d")
        .arg(&captures)
        .arg("--csv")
        .arg(out.path())
        .arg("-q")
        .assert()
        .code(0);
    let general =
        std::fs::read_to_string(find(out.path(), "PcaTriage_Output_GeneralDb.csv")).unwrap();
    assert!(general.to_lowercase().contains("mimikatz.exe"), "{general}");
}
