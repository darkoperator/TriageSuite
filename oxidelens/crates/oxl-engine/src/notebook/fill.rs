//! Placeholders (ruling Q6): `[name]` in a query's text, `name` matching
//! `[a-z][a-z0-9_]{0,31}`, filled in the engine before the SQL checks run,
//! so a filled query is checked like any other.
//!
//! Where a placeholder stands decides what it may be filled with:
//!
//! - **Inside a plain single-quoted literal** (`'%[name]%'`): any text, put
//!   in with each `'` doubled, so it can never end the literal.
//! - **In the query's code** (`INTERVAL ([minutes]) MINUTE`): a decimal
//!   number only, `-?[0-9]+(\.[0-9]+)?`; anything else is `invalid` naming
//!   the placeholder. A negative number goes in parenthesised, so `-[n]`
//!   never becomes the comment `--5`.
//! - **Inside an escape string (`E'…'`) or a dollar-quoted string
//!   (`$$…$$`, `$tag$…$tag$`)**: nothing. Doubling a quote does not close
//!   off either (a backslash escapes a quote in the first; the second ends
//!   only at its tag), so a placeholder there is `invalid`, never filled.
//! - **Inside a comment or a double-quoted identifier**: it is not a
//!   placeholder at all. It is left as written and is not one of the
//!   query's params; a starter file's own `-- params: [time]` header line is
//!   a comment for this reason.
//!
//! The scanner has to agree with DuckDB's lexer on where literals, comments
//! and identifiers begin and end, or a value it thinks is inside a literal
//! could land in code: line comments run to the end of the line, block
//! comments nest, `''` and `""` are escaped quotes, `\` escapes inside an
//! escape string only. `tests/notebook.rs` pins each of these against DuckDB
//! itself. Whatever the scanner decides, the filled text then passes every
//! check any query passes, so a mistake here can at worst change what one
//! read-only SELECT reads.

use crate::error::{EngineError, Result};
use crate::query::SQL_TEXT_MAX;
use std::collections::BTreeMap;

/// The most characters of a placeholder's name.
const MAX_NAME: usize = 32;

/// Where a placeholder stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Context {
    /// In the query's code.
    Code,
    /// Inside a plain single-quoted literal.
    Literal,
    /// Inside a quoted form a value cannot be quoted into; what it is.
    Sealed(&'static str),
}

/// One placeholder: its byte range in the text, its name, and where it
/// stands.
struct Placeholder<'a> {
    start: usize,
    end: usize,
    name: &'a str,
    context: Context,
}

/// The names of `sql`'s placeholders, each once, in the order first used.
/// Placeholders in comments and quoted identifiers are not counted. Total:
/// every text has an answer.
pub fn params_of(sql: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for p in scan(sql) {
        if !names.iter().any(|n| n == p.name) {
            names.push(p.name.to_string());
        }
    }
    names
}

/// `sql` with each placeholder replaced by its value in `values` (ruling
/// Q6; the module doc says how each place is filled). Names in `values`
/// that `sql` does not use are ignored.
///
/// `Invalid` for a placeholder with no value ("fill in [time]", naming every
/// one missing), a value outside a literal that is not a decimal number, a
/// placeholder inside an escape or dollar-quoted string, and a filled text
/// over `SQL_TEXT_MAX` characters. Total: every text and value has an
/// answer.
pub fn fill(sql: &str, values: &BTreeMap<String, String>) -> Result<String> {
    let placeholders = scan(sql);
    let mut missing: Vec<&str> = Vec::new();
    for p in &placeholders {
        if !values.contains_key(p.name) && !missing.contains(&p.name) {
            missing.push(p.name);
        }
    }
    if !missing.is_empty() {
        let names: Vec<String> = missing.iter().map(|n| format!("[{n}]")).collect();
        return Err(EngineError::Invalid(format!(
            "fill in {}",
            names.join(", ")
        )));
    }
    let mut out = String::with_capacity(sql.len());
    let mut chars = 0usize;
    let mut push = |out: &mut String, text: &str| -> Result<()> {
        chars = chars.saturating_add(text.chars().count());
        if chars > SQL_TEXT_MAX {
            return Err(EngineError::Invalid(format!(
                "the filled query is over {SQL_TEXT_MAX} characters"
            )));
        }
        out.push_str(text);
        Ok(())
    };
    let mut last = 0;
    for p in &placeholders {
        push(&mut out, &sql[last..p.start])?;
        // Every name was found above.
        let value = values.get(p.name).map_or("", String::as_str);
        match p.context {
            Context::Literal => push(&mut out, &value.replace('\'', "''"))?,
            Context::Code => {
                if !is_decimal(value) {
                    return Err(EngineError::Invalid(format!(
                        "[{}] stands outside a quoted literal, so its value must be a number \
                         (-?[0-9]+(.[0-9]+)?), not {:?}; to fill in text, put the placeholder \
                         inside quotes: '[{}]'",
                        p.name,
                        shown(value),
                        p.name
                    )));
                }
                if value.starts_with('-') {
                    push(&mut out, &format!("({value})"))?;
                } else {
                    push(&mut out, value)?;
                }
            }
            Context::Sealed(what) => {
                return Err(EngineError::Invalid(format!(
                    "[{}] is inside {what}, where a value cannot be quoted safely; put it in a \
                     plain '…' literal",
                    p.name
                )))
            }
        }
        last = p.end;
    }
    push(&mut out, &sql[last..])?;
    Ok(out)
}

/// `-?[0-9]+(\.[0-9]+)?`, the whole of `text`.
fn is_decimal(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    let (whole, fraction) = match digits.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (digits, None),
    };
    let all_digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    all_digits(whole) && fraction.is_none_or(all_digits)
}

/// The first 40 characters of a value, for a message.
fn shown(value: &str) -> String {
    let cut: String = value.chars().take(40).collect();
    if cut.len() < value.len() {
        format!("{cut}…")
    } else {
        cut
    }
}

/// A byte that continues an identifier: what may stand before `E'` without
/// making it part of a word (`name'…'` is not an escape string), and before
/// `$` without making it a dollar quote (`a$b$`). Every byte of a multi-byte
/// character counts, as DuckDB lets such characters into identifiers.
fn is_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// The placeholder `[name]` starting at `at` (which holds `[`), as the byte
/// just past its `]` and the name.
fn placeholder_at(bytes: &[u8], text: &str, at: usize) -> Option<(usize, String)> {
    let first = *bytes.get(at + 1)?;
    if !first.is_ascii_lowercase() {
        return None;
    }
    let mut i = at + 2;
    while i < bytes.len() && i - (at + 1) < MAX_NAME {
        let b = bytes[i];
        if b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' {
            i += 1;
        } else {
            break;
        }
    }
    (bytes.get(i) == Some(&b']')).then(|| (i + 1, text[at + 1..i].to_string()))
}

/// The dollar quote's delimiter (`$$` or `$tag$`) starting at `at`, if one
/// starts there.
fn dollar_tag(bytes: &[u8], at: usize) -> Option<usize> {
    let mut i = at + 1;
    if let Some(&b) = bytes.get(i) {
        if b.is_ascii_alphabetic() || b == b'_' {
            i += 1;
            while bytes
                .get(i)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                i += 1;
            }
        }
    }
    (bytes.get(i) == Some(&b'$')).then_some(i + 1)
}

/// Every placeholder of `sql` outside comments and quoted identifiers, in
/// order. Only ASCII bytes are ever matched, so each cut falls on a
/// character boundary.
fn scan(sql: &str) -> Vec<Placeholder<'_>> {
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut found = |start: usize, end: usize, context: Context| {
        out.push(Placeholder {
            start,
            end,
            name: &sql[start + 1..end - 1],
            context,
        });
    };
    while i < bytes.len() {
        let b = bytes[i];
        let next = bytes.get(i + 1).copied();
        match b {
            b'-' if next == Some(b'-') => {
                i = bytes[i..]
                    .iter()
                    .position(|&c| c == b'\n')
                    .map_or(bytes.len(), |p| i + p + 1);
            }
            b'/' if next == Some(b'*') => {
                let mut depth = 1usize;
                i += 2;
                while i < bytes.len() && depth > 0 {
                    if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
                        depth += 1;
                        i += 2;
                    } else if bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/') {
                        depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'"' {
                        if bytes.get(i + 1) == Some(&b'"') {
                            i += 2;
                            continue;
                        }
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            b'\'' => {
                let escape = i > 0
                    && matches!(bytes[i - 1], b'e' | b'E')
                    && (i < 2 || !is_word(bytes[i - 2]));
                let context = if escape {
                    Context::Sealed("an escape string (E'…')")
                } else {
                    Context::Literal
                };
                i += 1;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' if escape => i += 2,
                        b'\'' if bytes.get(i + 1) == Some(&b'\'') => i += 2,
                        b'\'' => {
                            i += 1;
                            break;
                        }
                        b'[' => match placeholder_at(bytes, sql, i) {
                            Some((end, _)) => {
                                found(i, end, context);
                                i = end;
                            }
                            None => i += 1,
                        },
                        _ => i += 1,
                    }
                }
            }
            b'$' if i == 0 || !is_word(bytes[i - 1]) => match dollar_tag(bytes, i) {
                Some(body) => {
                    let tag = &bytes[i..body];
                    let close = bytes[body..]
                        .windows(tag.len())
                        .position(|w| w == tag)
                        .map_or(bytes.len(), |p| body + p);
                    let mut j = body;
                    while j < close {
                        if bytes[j] == b'[' {
                            if let Some((end, _)) = placeholder_at(bytes, sql, j) {
                                if end <= close {
                                    found(j, end, Context::Sealed("a dollar-quoted string"));
                                    j = end;
                                    continue;
                                }
                            }
                        }
                        j += 1;
                    }
                    i = (close + tag.len()).min(bytes.len());
                }
                None => i += 1,
            },
            b'[' => match placeholder_at(bytes, sql, i) {
                Some((end, _)) => {
                    found(i, end, Context::Code);
                    i = end;
                }
                None => i += 1,
            },
            _ => i += 1,
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(sql: &str) -> Vec<(String, Context)> {
        scan(sql)
            .into_iter()
            .map(|p| (p.name.to_string(), p.context))
            .collect()
    }

    #[test]
    fn each_place_is_told_apart() {
        assert_eq!(
            names("SELECT [a], '[b]', E'[c]', $$[d]$$, \"[e]\", -- [f]\n/* [g] */ [h]"),
            [
                ("a".to_string(), Context::Code),
                ("b".to_string(), Context::Literal),
                ("c".to_string(), Context::Sealed("an escape string (E'…')")),
                ("d".to_string(), Context::Sealed("a dollar-quoted string")),
                ("h".to_string(), Context::Code),
            ]
        );
        // `''` inside a literal does not end it; `\'` ends a plain one.
        assert_eq!(
            names(r"SELECT 'it''s [a]', 'x\' [b]"),
            [
                ("a".to_string(), Context::Literal),
                ("b".to_string(), Context::Code),
            ]
        );
        // Positional parameters and `a$b$` are not dollar quotes.
        assert_eq!(
            names("SELECT $1 [a], x$y$ [b]"),
            [
                ("a".to_string(), Context::Code),
                ("b".to_string(), Context::Code),
            ]
        );
    }

    #[test]
    fn decimals() {
        for ok in [
            "0",
            "5",
            "-5",
            "2.5",
            "-0.25",
            "123456789012345678901234567890",
        ] {
            assert!(is_decimal(ok), "{ok}");
        }
        for bad in [
            "", "-", ".", "1.", ".5", "1e5", "+1", "1 ", "--1", "1.2.3", "٣",
        ] {
            assert!(!is_decimal(bad), "{bad}");
        }
    }
}
