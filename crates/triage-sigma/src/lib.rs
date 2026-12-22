//! Sigma detections for web server logs.
//!
//! Rules are analyst-supplied or vendored text, so loading them never panics:
//! every problem is a [`LoadError`] value.

pub mod level;
pub mod rule;

pub use level::{Level, UnknownLevel};
pub use rule::{parse_documents, LoadError, Parsed, Rule, RuleMeta, RuleOrigin};
