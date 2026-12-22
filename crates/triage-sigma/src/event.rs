//! What a rule is matched against.

/// The value of one field of an event, borrowed from the event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldValue<'a> {
    Str(&'a str),
    Int(i64),
}
