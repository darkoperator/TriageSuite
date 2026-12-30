//! The machine-readable contract a front end (OxideLens) drives the suite
//! through: `TriageSuite capabilities` says which protocol revision this
//! binary speaks and which commands and flags it offers, so the caller can
//! refuse a binary it does not understand instead of misreading its output.
//!
//! Additive only. Each list names what exists in this binary and nothing
//! more: a command or flag is added here in the same change that adds it.

/// Protocol revision. Bumped only when an existing machine-readable output
/// changes incompatibly; new commands and flags extend the lists below
/// without a bump.
pub const PROTOCOL: u32 = 1;

/// Subcommands, multi-word ones space-separated as typed.
pub const COMMANDS: [&str; 10] = [
    "run",
    "trace",
    "validate",
    "config check",
    "capabilities",
    "duckdb regenerate",
    "tools status",
    "tools install",
    "tools update-rules",
    "tools use",
];

/// Machine-protocol flags `run` accepts, without the leading `--`.
pub const RUN_FLAGS: [&str; 2] = ["progress-json", "cancel-on-stdin-eof"];

/// Machine-protocol flags `validate` accepts, without the leading `--`.
pub const VALIDATE_FLAGS: [&str; 1] = ["json"];

/// What `capabilities --json` prints.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Capabilities {
    pub protocol: u32,
    pub version: &'static str,
    pub commands: Vec<&'static str>,
    pub run_flags: Vec<&'static str>,
    pub validate_flags: Vec<&'static str>,
}

impl Capabilities {
    pub fn current() -> Self {
        Capabilities {
            protocol: PROTOCOL,
            version: env!("CARGO_PKG_VERSION"),
            commands: COMMANDS.to_vec(),
            run_flags: RUN_FLAGS.to_vec(),
            validate_flags: VALIDATE_FLAGS.to_vec(),
        }
    }

    /// The human form: the same facts as `key: value` lines, lists
    /// comma-separated (an empty list leaves the value empty, with no
    /// trailing space).
    pub fn to_lines(&self) -> String {
        [
            format!("protocol: {}", self.protocol),
            format!("version: {}", self.version),
            format!("commands: {}", self.commands.join(", ")),
            format!("run_flags: {}", self.run_flags.join(", ")),
            format!("validate_flags: {}", self.validate_flags.join(", ")),
        ]
        .map(|line| line.trim_end().to_string())
        .join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_field_order_and_names_are_the_documented_ones() {
        let json = serde_json::to_string(&Capabilities::current()).unwrap();
        assert_eq!(
            json,
            format!(
                r#"{{"protocol":1,"version":"{}","commands":["run","trace","validate","config check","capabilities","duckdb regenerate","tools status","tools install","tools update-rules","tools use"],"run_flags":["progress-json","cancel-on-stdin-eof"],"validate_flags":["json"]}}"#,
                env!("CARGO_PKG_VERSION")
            )
        );
    }
}
