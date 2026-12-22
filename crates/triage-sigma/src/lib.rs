//! Sigma detections for web server logs.
//!
//! Rules are analyst-supplied or vendored text, so loading them never panics:
//! every problem is a [`LoadError`] value.

pub mod condition;
pub mod event;
pub mod level;
pub mod rule;
pub mod value;

pub use condition::{parse_condition, Expr, Pattern};
pub use event::FieldValue;
pub use level::{Level, UnknownLevel};
pub use rule::{parse_documents, LoadError, Parsed, Rule, RuleMeta, RuleOrigin};
pub use value::{compile_value, Needle, ValueMatcher};
