//! Writes the paths of the installed tools into a user's TOML config, and
//! leaves the rest of it alone.

use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use toml_edit::{DocumentMut, Value};
use triage_core::error::RunExit;
use triage_tools::Tool;

/// Why a command could not do its work, by the exit code it means.
#[derive(Debug)]
pub enum Error {
    /// What the user gave is wrong.
    Invalid(String),
    /// Something is missing or failed.
    Failed(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub(crate) fn exit(&self) -> RunExit {
        match self {
            Error::Invalid(_) => RunExit::Usage,
            Error::Failed(_) => RunExit::InputMissing,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Error::Invalid(message) | Error::Failed(message)) = self;
        f.write_str(message)
    }
}

impl std::error::Error for Error {}

/// Sets `bin` of each tool in the config `toml`, which is created if it does
/// not exist. A file that is not valid TOML is not touched.
///
/// All else in it stays as it is, with one limit: where a tool's fields are
/// dotted keys with other keys between them (`hayabusa.csv`, `takajo.enabled`,
/// `hayabusa.rules`), toml_edit groups them, so those lines change order. Their
/// values and comments do not change.
pub fn write_bins(toml: &Path, bins: &[(Tool, PathBuf)]) -> Result<()> {
    let before = read(toml)?;
    let after = with_bins(toml, before.as_deref().unwrap_or_default(), bins)?;
    if before.as_ref() == Some(&after) {
        return Ok(());
    }
    replace(toml, &after)
}

/// Whether [`write_bins`] could write the paths of `tools`.
pub(crate) fn check_writable(toml: &Path, tools: &[Tool]) -> Result<()> {
    let text = read(toml)?.unwrap_or_default();
    let bins: Vec<_> = tools
        .iter()
        .map(|tool| (*tool, PathBuf::from(tool.key())))
        .collect();
    with_bins(toml, &text, &bins)?;
    match toml.parent() {
        Some(dir) if !dir.as_os_str().is_empty() && !dir.is_dir() => Err(Error::Failed(format!(
            "cannot create {}: there is no folder {}",
            toml.display(),
            dir.display()
        ))),
        _ => Ok(()),
    }
}

/// `None` when there is no such file.
fn read(toml: &Path) -> Result<Option<String>> {
    match fs::read_to_string(toml) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => {
            let message = format!("cannot read config {}: {e}", toml.display());
            Err(match e.kind() {
                // Not UTF-8, so not TOML.
                ErrorKind::InvalidData => Error::Invalid(message),
                _ => Error::Failed(message),
            })
        }
    }
}

/// Puts `text` in the place of the file `toml` in one step, so that a failure
/// does not leave half of it.
fn replace(toml: &Path, text: &str) -> Result<()> {
    let failed = |e| Error::Failed(format!("cannot write {}: {e}", toml.display()));
    // A link stays one: the file it leads to is replaced.
    let target = fs::canonicalize(toml).unwrap_or_else(|_| toml.to_path_buf());
    let permissions = fs::metadata(&target).ok().map(|meta| meta.permissions());
    if permissions.as_ref().is_some_and(|p| p.readonly()) {
        return Err(Error::Failed(format!("{} is read-only", toml.display())));
    }
    let mut name = target.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.tmp", std::process::id()));
    let new = target.with_file_name(name);
    let written = fs::write(&new, text)
        .and_then(|()| match permissions {
            Some(permissions) => fs::set_permissions(&new, permissions),
            None => Ok(()),
        })
        .and_then(|()| fs::rename(&new, &target));
    written.map_err(|e| {
        let _ = fs::remove_file(&new);
        failed(e)
    })
}

/// `text`, the contents of `toml`, with `bin` of each tool set.
fn with_bins(toml: &Path, text: &str, bins: &[(Tool, PathBuf)]) -> Result<String> {
    // toml_edit drops it.
    let (mark, body) = match text.strip_prefix('\u{feff}') {
        Some(body) => ("\u{feff}", body),
        None => ("", text),
    };
    let mut edited = body.to_string();
    for (tool, bin) in bins {
        edited = with_bin(&edited, tool.key(), bin)
            .map_err(|e| Error::Invalid(format!("{} was not changed: {e}", toml.display())))?;
    }
    Ok(format!("{mark}{edited}"))
}

fn with_bin(text: &str, key: &str, bin: &Path) -> std::result::Result<String, String> {
    let mut doc: DocumentMut = text
        .parse()
        .map_err(|e| format!("it is not valid TOML: {e}"))?;
    let bin = bin
        .to_str()
        .ok_or_else(|| format!("TOML cannot hold the path {}", bin.display()))?;
    let mut value = Value::from(bin);
    let Some(item) = doc.get_mut(key) else {
        return Ok(with_table(text, key, &value));
    };
    let table = item
        .as_table_like_mut()
        .ok_or_else(|| format!("{key} in it is not a table"))?;
    match table.get_mut("bin") {
        Some(item) => {
            let current = item
                .as_value_mut()
                .ok_or_else(|| format!("{key}.bin in it is a table"))?;
            if current.as_str() == Some(bin) {
                return Ok(text.to_string());
            }
            // The space and the comment around it.
            *value.decor_mut() = current.decor().clone();
            *current = value;
        }
        None => {
            table.insert("bin", toml_edit::Item::Value(value));
        }
    }
    Ok(merge(text, &doc.to_string()))
}

/// `text` with a table for the tool `key` at its end.
fn with_table(text: &str, key: &str, bin: &Value) -> String {
    let eol = line_ending(text);
    let mut new = text.to_string();
    if !new.is_empty() {
        end_line(&mut new, eol);
        new.push_str(eol);
    }
    new.push_str(&format!("[{key}]{eol}bin = {bin}{eol}"));
    new
}

/// `edited` with the lines it shares with `original` as they are there:
/// toml_edit ends every line it writes with `\n`. They normally differ in one
/// line; where toml_edit moved others too, all from the first to the last of
/// them get `original`'s first line ending.
fn merge(original: &str, edited: &str) -> String {
    let lines = |text| str::split_inclusive(text, '\n').collect::<Vec<&str>>();
    let (old, new) = (lines(original), lines(edited));
    let same = |(a, b): &(&&str, &&str)| without_ending(a) == without_ending(b);
    let start = old.iter().zip(&new).take_while(same).count();
    let end = old[start..]
        .iter()
        .rev()
        .zip(new[start..].iter().rev())
        .take_while(same)
        .count();

    let eol = line_ending(original);
    let mut merged = old[..start].concat();
    for line in &new[start..new.len() - end] {
        end_line(&mut merged, eol);
        merged.push_str(without_ending(line));
        merged.push_str(eol);
    }
    merged.push_str(&old[old.len() - end..].concat());
    if !original.ends_with('\n') {
        merged.truncate(without_ending(&merged).len());
    }
    merged
}

fn without_ending(line: &str) -> &str {
    let line = line.strip_suffix('\n').unwrap_or(line);
    line.strip_suffix('\r').unwrap_or(line)
}

/// How the first line of `text` ends.
fn line_ending(text: &str) -> &'static str {
    match text.split_once('\n') {
        Some((line, _)) if line.ends_with('\r') => "\r\n",
        _ => "\n",
    }
}

/// Ends the last line of `text` if it is not ended.
fn end_line(text: &mut String, eol: &str) {
    if !text.is_empty() && !text.ends_with('\n') {
        text.push_str(eol);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BIN: &str = r"C:\Users\Ana María\tools\hayabusa.exe";

    /// Sets Hayabusa's `bin` in `text`. The result has to be valid TOML with
    /// the path in it.
    fn set(text: &str) -> String {
        let bins = [(Tool::Hayabusa, PathBuf::from(BIN))];
        let after = with_bins(Path::new("x.toml"), text, &bins).unwrap();
        let parsed: toml::Table = after.trim_start_matches('\u{feff}').parse().unwrap();
        assert_eq!(parsed["hayabusa"]["bin"].as_str(), Some(BIN), "{after}");
        let again = with_bins(Path::new("x.toml"), &after, &bins).unwrap();
        assert_eq!(again, after);
        after
    }

    fn line() -> String {
        format!("bin = '{BIN}'")
    }

    #[test]
    fn a_missing_table_is_added_at_the_end() {
        let table = format!("[hayabusa]\n{}\n", line());
        assert_eq!(set(""), table);
        assert_eq!(set("# mine\n"), format!("# mine\n\n{table}"));
        // The last line is not ended.
        assert_eq!(
            set("# a\r\n[takajo]\r\nenabled = true"),
            format!(
                "# a\r\n[takajo]\r\nenabled = true\r\n\r\n{}",
                table.replace('\n', "\r\n")
            )
        );
    }

    #[test]
    fn only_the_line_of_bin_changes() {
        for (before, after) in [
            // Line endings are kept even where they are mixed.
            (
                "\u{feff}# a\r\n[hayabusa]\nbin = \"x\" # b\r\ncsv = true\n",
                format!("\u{feff}# a\r\n[hayabusa]\n{} # b\r\ncsv = true\n", line()),
            ),
            ("[hayabusa]\nbin = \"x\"", format!("[hayabusa]\n{}", line())),
            (
                "[hayabusa]\ncsv = true\n# bin = \"y\"\n\n[takajo]\n",
                format!(
                    "[hayabusa]\ncsv = true\n{}\n# bin = \"y\"\n\n[takajo]\n",
                    line()
                ),
            ),
            ("[hayabusa]", format!("[hayabusa]\n{}", line())),
            (
                "hayabusa.csv = true\nhayabusa.bin = \"x\"\n",
                format!("hayabusa.csv = true\nhayabusa.{}\n", line()),
            ),
            (
                "hayabusa = { bin = \"x\", csv = true } # c\r\n[iis]\r\n",
                format!("hayabusa = {{ {}, csv = true }} # c\r\n[iis]\r\n", line()),
            ),
        ] {
            assert_eq!(set(before), after);
        }
    }

    #[test]
    fn other_ways_to_write_the_table_take_a_bin_too() {
        set("hayabusa = { csv = true }\n");
        set("hayabusa.csv = true\n");
        set("[hayabusa.extra]\na = 1\n");
        set("[profiles.quick.hayabusa]\nbin = \"theirs\"\n");
    }

    #[test]
    fn what_cannot_be_edited_is_refused_and_untouched() {
        let td = tempfile::tempdir().unwrap();
        let toml = td.path().join("triage.toml");
        for text in [
            &b"[hayabusa"[..],
            b"hayabusa = 1\n",
            b"[[hayabusa]]\n",
            b"[hayabusa.bin]\n",
            b"# \xff\n",
        ] {
            fs::write(&toml, text).unwrap();
            let result = write_bins(&toml, &[(Tool::Hayabusa, PathBuf::from(BIN))]);
            assert!(matches!(result, Err(Error::Invalid(_))), "{result:?}");
            assert_eq!(fs::read(&toml).unwrap(), text);
        }
        assert_eq!(fs::read_dir(td.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_toml_that_cannot_be_written_is_an_error() {
        let td = tempfile::tempdir().unwrap();
        let bins = [(Tool::Hayabusa, PathBuf::from(BIN))];
        let nowhere = td.path().join("absent").join("triage.toml");
        assert!(matches!(
            check_writable(&nowhere, &[Tool::Hayabusa]),
            Err(Error::Failed(_))
        ));
        assert!(matches!(write_bins(&nowhere, &bins), Err(Error::Failed(_))));
        assert_eq!(fs::read_dir(td.path()).unwrap().count(), 0);
    }

    /// The documented limit: the order changes, and nothing else.
    #[test]
    fn interleaved_dotted_keys_keep_their_values_and_comments() {
        let before = "hayabusa.csv = true # a\r\ntakajo.enabled = true # b\r\n\
                      hayabusa.min_level = 'low' # c\r\n";
        let after = set(before);
        for line in before.lines() {
            assert!(after.lines().any(|l| l == line), "{line}: {after}");
        }
        assert_eq!(after.lines().count(), 4, "{after}");
        assert_eq!(after.matches("\r\n").count(), 4, "{after:?}");
    }
}
