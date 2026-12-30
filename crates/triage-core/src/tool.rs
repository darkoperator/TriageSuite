use crate::error::TriageError;
use crate::output::dataset::DatasetSpec;
use crate::output::router::OutputRouter;
use std::path::{Path, PathBuf};

/// Whether a tool's artifacts belong to a user or to the system when the
/// path carries no user information.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Unattributable artifacts land in users/unknown.
    UserSpecific,
    /// All artifacts land in system (e.g. Prefetch).
    SystemWide,
    /// Attribute to the in-capture user when derivable; otherwise system
    /// (e.g. LNK files: user profile -> users/<u>, else system-wide).
    UserElseSystem,
}

/// An artifact that was parsed, but not in full (`Tool::damaged`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Damaged {
    pub path: PathBuf,
    /// What was lost, such as `2 chunks (64 KB blocks) lost`.
    pub reason: String,
    /// Whether the loss makes the run a partial one (exit 5). A smaller loss
    /// is reported and leaves the exit code alone.
    pub partial: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Validation {
    Supported,
    Unsupported {
        reason: String,
    },
    Corrupt {
        reason: String,
    },
    Unreadable {
        error: String,
    },
    /// The artifact is valid but lies wholly outside the run's time range;
    /// it is skipped deliberately, neither unsupported nor failed.
    OutsideTimeRange {
        reason: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResourceClass {
    Light,
    Heavy,
}

/// One forensic parser. The shared runner drives discovery, validation,
/// attribution, output routing, the summary, and exit codes; the tool
/// supplies only what is artifact-specific.
pub trait Tool {
    /// Binary name as shown in output paths and the banner, e.g. "PETriage".
    fn binary_name(&self) -> &'static str;

    /// Case-insensitive filename globs used in directory mode.
    /// Patterns match the filename component only.
    fn patterns(&self) -> &[&'static str];

    /// Content validation (magic/structure), never extension-only (spec 3.2).
    fn validate_legacy(&self, path: &Path) -> bool;

    /// A tool whose run range lets it rule a file out before opening it
    /// returns the reason; `validate` then reports `OutsideTimeRange`.
    fn outside_time_range(&self, _path: &Path) -> Option<String> {
        None
    }

    fn validate(&self, path: &Path) -> Validation {
        if let Some(reason) = self.outside_time_range(path) {
            return Validation::OutsideTimeRange { reason };
        }
        if let Err(error) = std::fs::File::open(path) {
            return Validation::Unreadable {
                error: error.to_string(),
            };
        }
        if self.validate_legacy(path) {
            Validation::Supported
        } else if self.invalid_content_is_corrupt() {
            Validation::Corrupt {
                reason: "matching artifact failed content or structure validation".into(),
            }
        } else {
            Validation::Unsupported {
                reason: "content or structure is not supported by this parser".into(),
            }
        }
    }

    /// True when a filename match denotes an artifact strongly enough that a
    /// failed content check should be audited as corruption, not a skip.
    fn invalid_content_is_corrupt(&self) -> bool {
        false
    }

    /// Whether the orchestrator may skip an artifact whose content is
    /// byte-identical to one already parsed for this tool on this host.
    ///
    /// True for almost everything: two identical copies of the same `.pf` or
    /// hive are the same evidence collected twice, and parsing both would
    /// duplicate every row. This is the Zimmerman-compatible default.
    ///
    /// Return false when the artifact's *location* is itself part of what the
    /// tool reports, so that two identical files at different paths are two
    /// distinct findings rather than one. BrowserTriage is the case: it emits
    /// a `Profile` column, and a browser update leaves `Snapshots/<version>`
    /// copies byte-identical to the live profile's. Deduplicating those keeps
    /// the content but silently drops the second profile's attribution, which
    /// makes "which profiles held this extension" unanswerable.
    fn dedupe_by_content(&self) -> bool {
        true
    }

    /// The datasets this tool can emit.
    fn datasets(&self) -> &'static [DatasetSpec];

    /// Declared SQL types for this tool's dataset columns, used to build the
    /// DuckDB view layer.
    ///
    /// Defaulted to empty: a tool that declares nothing gets all-VARCHAR
    /// views, which is still better than no views. An override naming a
    /// column the tool does not actually emit is dropped at generation time
    /// and recorded, so a stale declaration degrades the view rather than
    /// breaking it.
    fn column_types(&self) -> &'static [crate::output::duckdb::types::DatasetColumnTypes] {
        &[]
    }

    /// Declared SQL types for this tool's *dynamic* datasets, matched by
    /// prefix rather than by exact id. Defaulted to empty: a tool whose
    /// dataset ids are all static has nothing to say here.
    fn dynamic_column_types(&self) -> &'static [crate::output::duckdb::types::DynamicColumnTypes] {
        &[]
    }

    fn scope(&self) -> Scope;

    fn resource_class(&self) -> ResourceClass {
        ResourceClass::Light
    }

    /// Parse one validated artifact, writing records through the router.
    /// Returns the number of records emitted for this artifact.
    fn parse(&self, path: &Path, out: &mut OutputRouter) -> Result<u64, TriageError>;

    /// Write what can only be known once every artifact has been read, such
    /// as a run summary. Called exactly once per run (per host under the
    /// orchestrator), after the last `parse` and before the router publishes,
    /// including when there were no files to parse or an output failure
    /// stopped parsing early.
    ///
    /// The router's identity is `Identity::System` on entry, because
    /// run-level rows belong to no one user. Any `Err` counts as an output
    /// failure (exit 4), whatever its variant; rows already written are still
    /// published unless the router itself failed.
    fn finish(&self, _out: &mut OutputRouter) -> Result<(), TriageError> {
        Ok(())
    }

    /// The artifacts parsed so far that count as parsed though part of what
    /// they held is lost, in the order they were read. Their other rows are
    /// written, so nothing else tells of the loss. Read once, after `finish`.
    fn damaged(&self) -> Vec<Damaged> {
        Vec::new()
    }

    /// A tool-specific `(field name, value)` for this tool's entry in the
    /// orchestrator's run manifest. Read once, after `finish`. The name sits
    /// beside the entry's own fields, so it must not repeat one of them.
    fn manifest_extension(&self) -> Option<(&'static str, serde_json::Value)> {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Ruled(Option<&'static str>);

    impl Tool for Ruled {
        fn binary_name(&self) -> &'static str {
            "RuledTriage"
        }
        fn patterns(&self) -> &[&'static str] {
            &["*"]
        }
        fn validate_legacy(&self, _path: &Path) -> bool {
            true
        }
        fn outside_time_range(&self, _path: &Path) -> Option<String> {
            self.0.map(str::to_string)
        }
        fn datasets(&self) -> &'static [DatasetSpec] {
            &[]
        }
        fn scope(&self) -> Scope {
            Scope::SystemWide
        }
        fn parse(&self, _path: &Path, _out: &mut OutputRouter) -> Result<u64, TriageError> {
            Ok(0)
        }
    }

    #[test]
    fn default_validate_reports_outside_time_range_before_opening() {
        let missing = Path::new("does-not-exist.bin");
        assert_eq!(
            Ruled(Some("too old")).validate(missing),
            Validation::OutsideTimeRange {
                reason: "too old".into()
            }
        );
        assert!(matches!(
            Ruled(None).validate(missing),
            Validation::Unreadable { .. }
        ));
    }
}
