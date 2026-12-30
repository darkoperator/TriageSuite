use std::path::Path;

use thiserror::Error;
use triage_core::text::printable;

#[derive(Debug, Error)]
pub enum EvtxTriageError {
    #[error("I/O error for {}: {source}", shown(path))]
    Io {
        path: std::path::PathBuf,
        source: std::io::Error,
    },
    #[error("EVTX parse error in {}: {message}", shown(path))]
    EvtxParse {
        path: std::path::PathBuf,
        message: String,
    },
    #[error("Map YAML parse error in {}: {source}", shown(path))]
    MapYaml {
        path: std::path::PathBuf,
        // Boxed: inline, this variant is the enum's largest, and with
        // Windows' 32-byte PathBuf it pushes every Result past clippy's
        // large-error limit.
        source: Box<serde_yml::Error>,
    },
    #[error("{0}")]
    Argument(String),
}

/// A path in the evidence, for a terminal.
fn shown(path: &Path) -> String {
    printable(&path.display().to_string())
}

impl EvtxTriageError {
    pub fn io(path: impl Into<std::path::PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    pub fn evtx_parse(path: impl Into<std::path::PathBuf>, message: impl Into<String>) -> Self {
        Self::EvtxParse {
            path: path.into(),
            message: message.into(),
        }
    }

    pub fn map_yaml(path: impl Into<std::path::PathBuf>, source: serde_yml::Error) -> Self {
        Self::MapYaml {
            path: path.into(),
            source: Box::new(source),
        }
    }
}

pub type Result<T> = std::result::Result<T, EvtxTriageError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argument_error_displays_message() {
        let e = EvtxTriageError::Argument("need --csv or --json".into());
        assert_eq!(e.to_string(), "need --csv or --json");
    }

    #[test]
    fn io_error_includes_path() {
        let e = EvtxTriageError::io(
            "/tmp/foo.evtx",
            std::io::Error::new(std::io::ErrorKind::NotFound, "not found"),
        );
        assert!(e.to_string().contains("/tmp/foo.evtx"));
    }
}
