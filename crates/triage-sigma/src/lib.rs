//! Sigma detections for web server logs.
//!
//! Rules are analyst-supplied or vendored text, so loading them never panics:
//! every problem is a [`LoadError`] value.

pub mod compile;
pub mod condition;
pub mod decode;
pub mod event;
pub mod fields;
pub mod level;
pub mod rule;
pub mod value;

pub use compile::{compile, CompiledRule, Hit};
pub use condition::{parse_condition, Expr, Pattern};
pub use decode::percent_decode;
pub use event::{Event, FieldValue};
pub use fields::{header_name, resolve_field, FieldKey};
pub use level::{Level, UnknownLevel};
pub use rule::{parse_documents, LoadError, Parsed, Rule, RuleMeta, RuleOrigin};
pub use value::{compile_value, Needle, ValueMatcher};
