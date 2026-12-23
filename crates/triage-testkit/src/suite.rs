//! Starting `TriageSuite` in tests.

use std::path::Path;
use std::process::Command;

/// `TriageSuite` (its test passes `env!("CARGO_BIN_EXE_TriageSuite")`) with
/// an empty tools folder. Otherwise a run without a config would start the
/// Hayabusa and Takajo that are installed for the user, and what a test sees
/// would depend on the machine. Every test uses this except those about
/// managed installs, which bring their own folder.
pub fn command(suite: impl AsRef<Path>) -> Command {
    let tools = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/no-tools");
    std::fs::create_dir_all(&tools).expect("create the empty tools folder");
    let mut command = Command::new(suite.as_ref());
    command.env("TRIAGE_TOOLS_DIR", tools);
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tools_folder_is_there_and_empty() {
        let command = command("TriageSuite");
        let (name, dir) = command.get_envs().next().unwrap();
        assert_eq!(name, "TRIAGE_TOOLS_DIR");
        assert_eq!(std::fs::read_dir(dir.unwrap()).unwrap().count(), 0);
    }
}
