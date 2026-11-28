//! SQL values are bound, never formatted into a statement. Step 3 put
//! lists of row and entry ids into statements as text through `id_list`;
//! they are bound now (`bind_ids`), and this test keeps that helper, or one
//! named like it, from coming back anywhere in the engine's source.

use std::path::{Path, PathBuf};

/// Every `.rs` file under `dir`, at any depth.
fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Whether `text` calls or defines `id_list(` as a name of its own: the
/// character before it is not one an identifier holds, so `valid_list(`
/// is not a match.
fn names_id_list(text: &str) -> bool {
    text.match_indices("id_list(").any(|(at, _)| {
        !text[..at]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_')
    })
}

#[test]
fn no_sql_is_built_from_formatted_id_lists() {
    // The matcher itself: a call, a definition and a path, not a longer name.
    assert!(names_id_list("x IN ({})\", id_list(chunk)"));
    assert!(names_id_list("pub(crate) fn id_list(ids: &[i64])"));
    assert!(names_id_list("crate::annot::id_list(chunk)"));
    assert!(!names_id_list("valid_list(x) bind_ids(chunk)"));

    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    sources(&src, &mut files);
    assert!(files.len() > 20, "the engine's source was found: {files:?}");
    let offenders: Vec<String> = files
        .iter()
        .filter(|f| names_id_list(&std::fs::read_to_string(f).unwrap()))
        .map(|f| f.strip_prefix(&src).unwrap().display().to_string())
        .collect();
    assert!(
        offenders.is_empty(),
        "ids formatted into SQL with id_list; bind them with bind_ids: {offenders:?}"
    );
}
