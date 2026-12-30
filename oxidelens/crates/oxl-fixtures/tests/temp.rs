//! A test that loads a case leaves nothing in the temporary folder.

use oxl_engine::{load_run, Actor};
use oxl_fixtures::{new_case, tempdir, two_hosts};
use std::path::PathBuf;

#[test]
fn a_loaded_case_is_gone_with_its_folder() {
    let d = tempdir().unwrap();
    let root = d.path().to_path_buf();
    // Also a case that is not at the top.
    let cases: [PathBuf; 2] = [root.clone(), root.join("below/it")];
    for dir in &cases {
        std::fs::create_dir_all(dir).unwrap();
        let run = two_hosts(dir);
        let mut case = new_case(dir);
        load_run(&mut case, &run, &Actor::Analyst("tester".into())).unwrap();
        let source = case.data_dir().join("src_1");
        assert!(std::fs::read_dir(&source).unwrap().count() > 0);
        // It is sealed, so a plain temporary directory would stay.
        #[cfg(unix)]
        assert!(std::fs::metadata(&source).unwrap().permissions().readonly());
    }
    drop(d);
    assert!(!root.exists());
}

/// A folder a test links to is another's, and keeps its mode and files.
#[cfg(unix)]
#[test]
fn a_linked_folder_is_left_as_it_is() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let other = tempfile::tempdir().unwrap();
    let sealed = other.path().join("x.data/src_1");
    std::fs::create_dir_all(&sealed).unwrap();
    std::fs::write(sealed.join("0.parquet"), "rows").unwrap();
    let mode = |mode| std::fs::set_permissions(&sealed, PermissionsExt::from_mode(mode)).unwrap();
    mode(0o500);

    let d = tempdir().unwrap();
    let root = d.path().to_path_buf();
    std::fs::create_dir(root.join("y.data")).unwrap();
    symlink(&sealed, root.join("y.data/src_1")).unwrap();
    symlink(other.path().join("x.data"), root.join("z.data")).unwrap();
    symlink(other.path(), root.join("all")).unwrap();
    drop(d);

    assert!(!root.exists());
    let left = std::fs::metadata(&sealed).unwrap().permissions().mode();
    assert_eq!(left & 0o777, 0o500);
    assert!(sealed.join("0.parquet").exists());
    mode(0o700);
}
