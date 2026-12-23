//! What a rule is matched against.

use crate::FieldKey;

/// The value of one field of an event, borrowed from the event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldValue<'a> {
    Str(&'a str),
    Int(i64),
}

/// One logged request.
pub trait Event {
    /// The field's value as logged, `None` when the event has no such field.
    ///
    /// A header field, `Other("cs(name)")`, may be logged under either that
    /// name or the bare one; [`header_name`](crate::header_name) gives the
    /// latter.
    fn field(&self, key: &FieldKey) -> Option<FieldValue<'_>>;

    /// The whole line as read, which keywords are searched for in.
    fn raw_line(&self) -> &str;

    /// Whether every field's value is a verbatim part of the raw line, between
    /// characters that are not part of an escape. A `cs-uri` may also be a stem
    /// and a query of the line joined by `?`.
    ///
    /// It lets one look at the line rule out most rules; without it each rule
    /// is evaluated. Rules are missed if it is `true` and does not hold.
    fn values_in_raw_line(&self) -> bool {
        false
    }
}
