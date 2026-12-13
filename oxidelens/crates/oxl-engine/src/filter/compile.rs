//! `FilterNode` -> SQL.
//!
//! The fragment is a boolean expression over one relation's columns, with no
//! leading `WHERE`, so a query can AND it with other fragments and place it
//! after `FROM main."<relation>"`. Every value in the document becomes a
//! bound parameter; the only text from the document written into the SQL is
//! a column name, and only after it was found in the catalog, through
//! `quote_ident`. The constants the engine itself writes (`''`, the regex
//! `'i'` flag) are not document values.
//!
//! Every leaf is wrapped in `COALESCE(…, FALSE)`, so a condition on a NULL
//! cell is false rather than unknown. That makes `not` the exact complement
//! of what it wraps: "not contains x" keeps the rows whose cell is empty,
//! as an analyst reading the chip would expect, instead of dropping them
//! the way SQL's three-valued logic would.

use super::{check_caps, FilterNode, Leaf, Op, MARK_COLUMN};
use crate::catalog::{ColumnInfo, SqlType};
use crate::error::{EngineError, Result};
use crate::query::{MARK_AGENT_MALICIOUS, MARK_MALICIOUS, MARK_MALICIOUS_FLAGGED, MARK_SUSPICIOUS};
use crate::record::CURRENT_MARKS;
use crate::time::parse_utc_text;
use duckdb::types::Value as SqlValue;
use serde_json::Value;
use triage_core::output::duckdb::sql::quote_ident;

/// A boolean SQL expression and the parameters its `?` placeholders bind,
/// in order.
#[derive(Debug, Clone, PartialEq)]
pub struct SqlFragment {
    pub sql: String,
    pub params: Vec<SqlValue>,
}

/// The value a `_mark` condition takes for the absence of any mark; the
/// others are the marks as `ox.row_state` spells them.
pub(crate) const MARK_NONE: &str = "none";

/// Every value a `_mark` condition takes.
const MARK_VALUES: [&str; 5] = [
    MARK_SUSPICIOUS,
    MARK_MALICIOUS,
    MARK_MALICIOUS_FLAGGED,
    MARK_AGENT_MALICIOUS,
    MARK_NONE,
];

/// Compile `node` against `columns`, the catalogued columns of the relation
/// it will run over, for a case at the current format (`_mark` reads
/// `ox.row_state`). `Invalid` on an unknown column or a value of the wrong
/// shape.
pub fn compile_filter(node: &FilterNode, columns: &[ColumnInfo]) -> Result<SqlFragment> {
    compile_filter_over(node, columns, CURRENT_MARKS)
}

/// `compile_filter`, with `_mark` read from `marks`, the case's relation of
/// marks (`marks_relation`).
pub(crate) fn compile_filter_over(
    node: &FilterNode,
    columns: &[ColumnInfo],
    marks: &str,
) -> Result<SqlFragment> {
    // Bounds the recursion below as well as enforcing the caps.
    check_caps(node)?;
    let mut params = Vec::new();
    let sql = node_sql(node, &Over { columns, marks }, &mut params)?;
    Ok(SqlFragment { sql, params })
}

/// What a document compiles over: the relation's catalogued columns, and
/// the relation of marks `_mark` reads.
struct Over<'a> {
    columns: &'a [ColumnInfo],
    marks: &'a str,
}

fn node_sql(node: &FilterNode, over: &Over, params: &mut Vec<SqlValue>) -> Result<String> {
    let (children, joiner, identity) = match node {
        FilterNode::And(children) => (children, " AND ", "TRUE"),
        FilterNode::Or(children) => (children, " OR ", "FALSE"),
        FilterNode::Not(inner) => return Ok(format!("(NOT {})", node_sql(inner, over, params)?)),
        FilterNode::Leaf(leaf) => return leaf_sql(leaf, over, params),
    };
    // An empty `and` is every row and an empty `or` none: the identities, so
    // that removing the last chip of a group does what the group said.
    if children.is_empty() {
        return Ok(identity.into());
    }
    let parts = children
        .iter()
        .map(|child| node_sql(child, over, params))
        .collect::<Result<Vec<_>>>()?;
    Ok(format!("({})", parts.join(joiner)))
}

fn invalid(leaf: &Leaf, what: &str) -> EngineError {
    EngineError::Invalid(format!("filter on \"{}\": {what}", leaf.column))
}

/// A leaf's value, taken apart by the shape its operator takes. Whatever
/// depends on the column (a timestamp's form, an integer's range, `_mark`'s
/// two values) is checked where the value is used.
pub(super) enum LeafValue<'a> {
    /// `is_empty`, `not_empty`, `conversion_failed`: no value (`null`).
    Nothing,
    /// `eq`, `ne`, `contains`, `not_contains`, `starts_with`, `ends_with`,
    /// `regex`: one string.
    Text(&'a str),
    /// `in`, `not_in`: a list of strings, possibly empty.
    Texts(Vec<&'a str>),
    /// `gt`, `gte`, `lt`, `lte`: one string, number or boolean.
    Ordered(&'a Value),
    /// `between`: exactly two, each a string, number or boolean.
    Range(&'a Value, &'a Value),
}

/// `leaf.value` as the shape `leaf.op` takes, or `Invalid` naming it. The
/// one place a value's shape is decided: `check_caps` calls it on every
/// leaf of every document, and the compiler takes values apart only through
/// it. Not recursive: a list is looked into one level, and a value that
/// nests is refused.
pub(super) fn leaf_value(leaf: &Leaf) -> Result<LeafValue<'_>> {
    let wrong = |wants: &str| invalid(leaf, &format!("{} takes {wants}", op_name(leaf.op)));
    let ordered = |v: &Value| matches!(v, Value::String(_) | Value::Number(_) | Value::Bool(_));
    match leaf.op {
        Op::IsEmpty | Op::NotEmpty | Op::ConversionFailed => leaf
            .value
            .is_null()
            .then_some(LeafValue::Nothing)
            .ok_or_else(|| wrong("no value")),
        Op::Eq
        | Op::Ne
        | Op::Contains
        | Op::NotContains
        | Op::StartsWith
        | Op::EndsWith
        | Op::Regex => leaf
            .value
            .as_str()
            .map(LeafValue::Text)
            .ok_or_else(|| wrong("a string")),
        Op::In | Op::NotIn => leaf
            .value
            .as_array()
            .and_then(|values| values.iter().map(Value::as_str).collect::<Option<Vec<_>>>())
            .map(LeafValue::Texts)
            .ok_or_else(|| wrong("a list of strings")),
        Op::Gt | Op::Gte | Op::Lt | Op::Lte => Some(&leaf.value)
            .filter(|v| ordered(v))
            .map(LeafValue::Ordered)
            .ok_or_else(|| wrong("a string, a number or a boolean")),
        Op::Between => match leaf.value.as_array().map(Vec::as_slice) {
            Some([low, high]) if ordered(low) && ordered(high) => Ok(LeafValue::Range(low, high)),
            _ => Err(wrong("[low, high], each a string, a number or a boolean")),
        },
    }
}

fn leaf_sql(leaf: &Leaf, over: &Over, params: &mut Vec<SqlValue>) -> Result<String> {
    if leaf.column == MARK_COLUMN {
        return mark_sql(leaf, over.marks, params);
    }
    let column = over
        .columns
        .iter()
        .find(|c| c.name == leaf.column)
        .ok_or_else(|| EngineError::Invalid(format!("unknown column \"{}\"", leaf.column)))?;
    let (negated, positive) = match leaf.op {
        Op::Ne => (true, Op::Eq),
        Op::NotContains => (true, Op::Contains),
        Op::NotIn => (true, Op::In),
        Op::NotEmpty => (true, Op::IsEmpty),
        op => (false, op),
    };
    let expr = positive_sql(leaf, positive, column, params)?;
    let not = if negated { "NOT " } else { "" };
    Ok(format!("{not}{}", null_safe(&expr)))
}

/// `expr` with NULL read as false, so a condition on an empty cell is false
/// and `NOT` of it is the exact complement. Filter leaves and search terms
/// both go through here.
pub(crate) fn null_safe(expr: &str) -> String {
    format!("COALESCE({expr}, FALSE)")
}

/// True where a typed column's text did not convert: the typed value
/// (`typed`, SQL) is NULL while the text (`text`, SQL) is there and not
/// empty. An empty cell, NULL or `''`, has not failed. The one predicate
/// behind the grid's `failed` flag, the `conversion_failed` filter and the
/// row detail's `failed`, so the three cannot disagree. Never NULL.
pub(crate) fn failed_sql(text: &str, typed: &str) -> String {
    format!("({typed} IS NULL AND coalesce(CAST({text} AS VARCHAR), '') <> '')")
}

/// Where a literal needle must appear in the text.
#[derive(Clone, Copy)]
pub(crate) enum LiteralMatch {
    Contains,
    StartsWith,
    EndsWith,
}

/// `haystack` (SQL) tested for the literal text `needle`, which is pushed as
/// a parameter as written. Unless `case_sensitive`, both sides are lowered
/// first, which is what `ILIKE` does to them.
///
/// These are DuckDB's substring functions rather than `LIKE` with the needle
/// escaped: the two select the same rows, but `LIKE … ESCAPE` runs the
/// general pattern matcher over every row and costs about twice as much.
///
/// A needle of ASCII with no letter in it is compared as written, because
/// lowering cannot change whether it matches: it leaves such a needle
/// as it is, and lowering the text maps each character on its own, never
/// to an ASCII character that is not a letter unless it already was one.
/// Lowering every cell was most of the cost of a find over 20 M rows.
///
/// Any other needle without `%`, `_` or `\` is matched with `ILIKE` and no
/// `ESCAPE`, which selects the same rows as lowering both sides without
/// building a lowered copy of each cell: over 20 M rows it took a find for
/// a word from about 10 s to under 5 s. A needle with one of those three
/// would need `ESCAPE`, and so keeps the lowered substring test.
pub(crate) fn literal_sql(
    haystack: &str,
    needle: &str,
    shape: LiteralMatch,
    case_sensitive: bool,
    params: &mut Vec<SqlValue>,
) -> String {
    let case_sensitive =
        case_sensitive || (needle.is_ascii() && !needle.bytes().any(|b| b.is_ascii_alphabetic()));
    if !case_sensitive && !needle.contains(['%', '_', '\\']) {
        let pattern = match shape {
            LiteralMatch::Contains => format!("%{needle}%"),
            LiteralMatch::StartsWith => format!("{needle}%"),
            LiteralMatch::EndsWith => format!("%{needle}"),
        };
        params.push(SqlValue::Text(pattern));
        return format!("{haystack} ILIKE ?");
    }
    params.push(SqlValue::Text(needle.to_string()));
    let function = match shape {
        LiteralMatch::Contains => "contains",
        LiteralMatch::StartsWith => "starts_with",
        LiteralMatch::EndsWith => "ends_with",
    };
    format!(
        "{function}({}, {})",
        fold(haystack, case_sensitive),
        fold("?", case_sensitive)
    )
}

/// `haystack` (SQL) tested for being exactly the text `needle`, which is
/// pushed as a parameter; both sides lowered first unless `case_sensitive`,
/// as an `eq` filter on a column's text compares them.
pub(crate) fn literal_eq_sql(
    haystack: &str,
    needle: &str,
    case_sensitive: bool,
    params: &mut Vec<SqlValue>,
) -> String {
    params.push(SqlValue::Text(needle.to_string()));
    format!(
        "{} = {}",
        fold(haystack, case_sensitive),
        fold("?", case_sensitive)
    )
}

/// `haystack` (SQL) tested against the regex `pattern`, which is pushed as a
/// parameter; case-insensitive unless `case_sensitive`.
pub(crate) fn regex_sql(
    haystack: &str,
    pattern: &str,
    case_sensitive: bool,
    params: &mut Vec<SqlValue>,
) -> String {
    params.push(SqlValue::Text(pattern.to_string()));
    let flags = if case_sensitive { "" } else { ", 'i'" };
    format!("regexp_matches({haystack}, ?{flags})")
}

/// The SQL for a non-negated operator.
fn positive_sql(
    leaf: &Leaf,
    op: Op,
    column: &ColumnInfo,
    params: &mut Vec<SqlValue>,
) -> Result<String> {
    let text = quote_ident(&column.text_column);
    let fold = |sql: &str| fold(sql, leaf.case_sensitive);
    // `op` is `leaf.op` made positive by `leaf_sql`, which takes the same
    // shape of value, so each operator meets the shape `leaf_value` gave it.
    match (op, leaf_value(leaf)?) {
        (Op::Eq, LeafValue::Text(value)) => {
            params.push(SqlValue::Text(value.to_string()));
            Ok(format!("{} = {}", fold(&text), fold("?")))
        }
        (Op::In, LeafValue::Texts(values)) => {
            if values.is_empty() {
                return Ok("FALSE".into());
            }
            let slots = vec![fold("?"); values.len()].join(", ");
            params.extend(values.into_iter().map(|v| SqlValue::Text(v.to_string())));
            Ok(format!("{} IN ({slots})", fold(&text)))
        }
        (Op::Contains | Op::StartsWith | Op::EndsWith, LeafValue::Text(needle)) => {
            let shape = match op {
                Op::Contains => LiteralMatch::Contains,
                Op::StartsWith => LiteralMatch::StartsWith,
                _ => LiteralMatch::EndsWith,
            };
            Ok(literal_sql(
                &text,
                needle,
                shape,
                leaf.case_sensitive,
                params,
            ))
        }
        (Op::Regex, LeafValue::Text(pattern)) => {
            Ok(regex_sql(&text, pattern, leaf.case_sensitive, params))
        }
        (Op::IsEmpty, LeafValue::Nothing) => Ok(format!("({text} IS NULL OR {text} = '')")),
        (Op::ConversionFailed, LeafValue::Nothing) => {
            let typed = column
                .typed_column
                .as_deref()
                .ok_or_else(|| invalid(leaf, "conversion_failed needs a typed column"))?;
            Ok(failed_sql(&text, &quote_ident(typed)))
        }
        (Op::Gt | Op::Gte | Op::Lt | Op::Lte, LeafValue::Ordered(value)) => {
            let (lhs, rhs) = ordered_operand(leaf, value, column, params)?;
            let cmp = match op {
                Op::Gt => ">",
                Op::Gte => ">=",
                Op::Lt => "<",
                _ => "<=",
            };
            Ok(format!("{lhs} {cmp} {rhs}"))
        }
        (Op::Between, LeafValue::Range(low, high)) => {
            let (lhs, low) = ordered_operand(leaf, low, column, params)?;
            let (lhs_high, high) = ordered_operand(leaf, high, column, params)?;
            // The left side is chosen by the bound's kind, so a mismatch is
            // a number paired with a string on an untyped column.
            if lhs != lhs_high {
                return Err(invalid(leaf, "between bounds must be of the same kind"));
            }
            Ok(format!("{lhs} BETWEEN {low} AND {high}"))
        }
        // Negated operators were turned positive by `leaf_sql`, and every
        // positive one is paired above with the shape `leaf_value` gives it.
        _ => Err(EngineError::Internal(format!(
            "filter on \"{}\": {} reached positive_sql as {} with a value not of its shape",
            leaf.column,
            op_name(leaf.op),
            op_name(op)
        ))),
    }
}

/// `lower(…)` unless the comparison is case-sensitive.
fn fold(sql: &str, case_sensitive: bool) -> String {
    if case_sensitive {
        sql.to_string()
    } else {
        format!("lower({sql})")
    }
}

/// The left and right sides of an ordered comparison against `value`, with
/// the value pushed as a parameter.
///
/// On a typed column the value is checked here against the column's type,
/// so the `CAST` in the SQL cannot fail at run time. On an untyped column a
/// JSON number compares numerically and a string compares as text.
fn ordered_operand(
    leaf: &Leaf,
    value: &Value,
    column: &ColumnInfo,
    params: &mut Vec<SqlValue>,
) -> Result<(String, String)> {
    let text = quote_ident(&column.text_column);
    if let (Some(typed), Some(sql_type)) = (&column.typed_column, column.sql_type) {
        let bound = typed_value(value, sql_type).ok_or_else(|| {
            invalid(
                leaf,
                &format!("{} needs a {} value", op_name(leaf.op), type_hint(sql_type)),
            )
        })?;
        params.push(bound);
        return Ok((quote_ident(typed), format!("CAST(? AS {})", sql_type.sql())));
    }
    match value {
        Value::Number(number) => {
            let number = number
                .as_f64()
                .ok_or_else(|| invalid(leaf, "number out of range"))?;
            params.push(SqlValue::Double(number));
            Ok((format!("TRY_CAST({text} AS DOUBLE)"), "?".into()))
        }
        Value::String(s) => {
            params.push(SqlValue::Text(s.clone()));
            Ok((
                fold(&text, leaf.case_sensitive),
                fold("?", leaf.case_sensitive),
            ))
        }
        _ => Err(invalid(
            leaf,
            &format!("{} expects a number or a string", op_name(leaf.op)),
        )),
    }
}

/// `value` as a parameter of `sql_type`, or `None` when it is not one.
fn typed_value(value: &Value, sql_type: SqlType) -> Option<SqlValue> {
    match sql_type {
        SqlType::Timestamp => parse_utc_text(value.as_str()?).map(SqlValue::Text),
        SqlType::BigInt => value
            .as_i64()
            .or_else(|| value.as_str()?.parse().ok())
            .map(SqlValue::BigInt),
        SqlType::UBigInt => value
            .as_u64()
            .or_else(|| value.as_str()?.parse().ok())
            .map(SqlValue::UBigInt),
        SqlType::Boolean => value.as_bool().map(SqlValue::Boolean),
    }
}

fn type_hint(sql_type: SqlType) -> &'static str {
    match sql_type {
        SqlType::Timestamp => "UTC timestamp (YYYY-MM-DDTHH:MM:SS[.f]Z)",
        SqlType::BigInt => "signed integer",
        SqlType::UBigInt => "unsigned integer",
        SqlType::Boolean => "boolean",
    }
}

fn op_name(op: Op) -> String {
    serde_json::to_value(op)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// `_mark`: the row's mark in `marks` (`ox.row_state`, or what stands in
/// for it below format 3). `"none"` is the absence of any mark.
fn mark_sql(leaf: &Leaf, marks: &str, params: &mut Vec<SqlValue>) -> Result<String> {
    let one = |value: &str, params: &mut Vec<SqlValue>| -> Result<String> {
        let exists = format!(
            "EXISTS (SELECT 1 FROM {marks} AS ox_m WHERE ox_m.row_id = {}",
            quote_ident("_ox_row")
        );
        match value {
            MARK_NONE => Ok(format!("NOT {exists})")),
            MARK_SUSPICIOUS | MARK_MALICIOUS | MARK_MALICIOUS_FLAGGED | MARK_AGENT_MALICIOUS => {
                params.push(SqlValue::Text(value.into()));
                Ok(format!("{exists} AND ox_m.mark = ?)"))
            }
            _ => Err(invalid(
                leaf,
                &format!(
                    "{MARK_COLUMN} is one of {}",
                    MARK_VALUES.map(|v| format!("\"{v}\"")).join(", ")
                ),
            )),
        }
    };
    match (leaf.op, leaf_value(leaf)?) {
        (Op::Eq, LeafValue::Text(value)) => one(value, params),
        (Op::Ne, LeafValue::Text(value)) => Ok(format!("NOT {}", one(value, params)?)),
        (Op::In, LeafValue::Texts(values)) => {
            if values.is_empty() {
                return Ok("FALSE".into());
            }
            let parts = values
                .into_iter()
                .map(|v| one(v, params))
                .collect::<Result<Vec<_>>>()?;
            Ok(format!("({})", parts.join(" OR ")))
        }
        _ => Err(invalid(leaf, &format!("{MARK_COLUMN} takes eq, ne or in"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Found on the first real run: `ILIKE ? ESCAPE '\'` sends every row
    /// through DuckDB's general pattern matcher, which no rewrite reaches
    /// once there is an `ESCAPE`. Searching 75,000 events for a word took
    /// 640 ms that way and 300 ms as a substring test, with the same rows.
    #[test]
    fn a_literal_match_is_a_substring_test_not_a_pattern() {
        let compiled = |shape, case_sensitive| {
            let mut params = Vec::new();
            let sql = literal_sql("\"c\"", "50%_a\\B", shape, case_sensitive, &mut params);
            // The needle is bound as written: nothing in it is a wildcard.
            assert_eq!(params, [SqlValue::Text("50%_a\\B".into())]);
            sql
        };
        assert_eq!(
            compiled(LiteralMatch::Contains, false),
            "contains(lower(\"c\"), lower(?))"
        );
        assert_eq!(
            compiled(LiteralMatch::StartsWith, false),
            "starts_with(lower(\"c\"), lower(?))"
        );
        assert_eq!(
            compiled(LiteralMatch::EndsWith, false),
            "ends_with(lower(\"c\"), lower(?))"
        );
        assert_eq!(compiled(LiteralMatch::Contains, true), "contains(\"c\", ?)");
        assert_eq!(
            compiled(LiteralMatch::StartsWith, true),
            "starts_with(\"c\", ?)"
        );
        assert_eq!(
            compiled(LiteralMatch::EndsWith, true),
            "ends_with(\"c\", ?)"
        );
    }

    /// Measured on a case scaled to 20 M rows: lowering every cell was most
    /// of a find's cost, and a needle with no letter in it (an address, a
    /// number, a /24 prefix) cannot be changed by lowering either side.
    #[test]
    fn a_needle_with_no_letters_is_not_lowered() {
        let compiled = |needle: &str, shape| {
            let mut params = Vec::new();
            let sql = literal_sql("\"c\"", needle, shape, false, &mut params);
            assert_eq!(params, [SqlValue::Text(needle.into())]);
            sql
        };
        for needle in ["10.0.0.5", "10.0.0.", "4624", "-1", "", "%_\\ :/"] {
            assert_eq!(
                compiled(needle, LiteralMatch::Contains),
                "contains(\"c\", ?)"
            );
            assert_eq!(
                compiled(needle, LiteralMatch::StartsWith),
                "starts_with(\"c\", ?)"
            );
            assert_eq!(
                compiled(needle, LiteralMatch::EndsWith),
                "ends_with(\"c\", ?)"
            );
        }
    }

    /// Measured on the same case: `ILIKE` with the needle as a bound pattern
    /// took a find for `svchost` from 9.7–10.9 s to 4.4–4.8 s, with the same
    /// hits. A needle holding `%`, `_` or `\` would need `ESCAPE`, which runs
    /// the general pattern matcher, so it keeps the lowered substring test.
    #[test]
    fn a_needle_with_letters_is_an_ilike_pattern() {
        let compiled = |needle: &str, shape, case_sensitive| {
            let mut params = Vec::new();
            let sql = literal_sql("\"c\"", needle, shape, case_sensitive, &mut params);
            (sql, params)
        };
        let text = |s: &str| vec![SqlValue::Text(s.into())];
        // One letter, ASCII or not, or any non-ASCII character needs folding.
        for needle in ["ws01", "10.0.0.5a", "Z", "é1", "1\u{212A}", "²"] {
            assert_eq!(
                compiled(needle, LiteralMatch::Contains, false),
                ("\"c\" ILIKE ?".to_string(), text(&format!("%{needle}%"))),
                "{needle:?}"
            );
            assert_eq!(
                compiled(needle, LiteralMatch::StartsWith, false),
                ("\"c\" ILIKE ?".to_string(), text(&format!("{needle}%"))),
                "{needle:?}"
            );
            assert_eq!(
                compiled(needle, LiteralMatch::EndsWith, false),
                ("\"c\" ILIKE ?".to_string(), text(&format!("%{needle}"))),
                "{needle:?}"
            );
        }
        for needle in ["50%a", "a_b", "C:\\Windows"] {
            assert_eq!(
                compiled(needle, LiteralMatch::Contains, false),
                ("contains(lower(\"c\"), lower(?))".to_string(), text(needle)),
                "{needle:?}"
            );
        }
        assert_eq!(
            compiled("ws01", LiteralMatch::Contains, true),
            ("contains(\"c\", ?)".to_string(), text("ws01"))
        );
    }

    /// Each rewrite selects the same rows as lowering both sides, in DuckDB
    /// itself, including over text whose lowering turns a non-ASCII
    /// character into an ASCII one (the Kelvin sign into `k`, dotted capital
    /// I into `i`), changes its length in bytes, or depends on position
    /// (final sigma).
    #[test]
    fn every_rewrite_selects_the_rows_of_the_lowered_test() {
        let conn = duckdb::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE t (c VARCHAR);
             INSERT INTO t VALUES
               ('10.0.0.5'), ('X10.0.0.5Y'), ('\u{130}10.0.0.5'), ('10.0.0.5\u{212A}'),
               ('\u{212A}-1'), ('-1\u{130}'), ('\u{1E9E}4624\u{1E9E}'), ('ÄÖÜ 4624'),
               ('%_\\ :/'), ('a%_\\ :/b'), (''), (NULL),
               ('SVCHOST.EXE'), ('C:\\svc\u{212A}ost'), ('\u{17F}vchost'), ('İd'), ('id'),
               ('Straße'), ('STRA\u{1E9E}E'), ('ΟΔΟΣ'), ('οδος'), ('οδοσ'),
               ('\u{1C5}'), ('\u{1C6}'), ('äöü'), ('50%A'), ('A_B'), ('c:\\windows');",
        )
        .unwrap();
        let rows = |sql: &str, param: &SqlValue| -> Vec<Option<String>> {
            let SqlValue::Text(param) = param else {
                panic!("{param:?}")
            };
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT c FROM t WHERE {sql} ORDER BY c NULLS LAST"
                ))
                .unwrap();
            stmt.query_map([param], |r| r.get(0))
                .unwrap()
                .map(|row| row.unwrap())
                .collect()
        };
        let needles = [
            "10.0.0.5",
            "0.5",
            "-1",
            "4624",
            " 4624",
            "%_\\ :/",
            "",
            "svchost",
            "SVCHOST",
            "k",
            "s",
            "i",
            "id",
            "ß",
            "\u{1E9E}",
            "straße",
            "σ",
            "ς",
            "Σ",
            "οδος",
            "\u{1C6}",
            "ÄÖÜ",
            "50%a",
            "a_b",
            "C:\\Windows",
        ];
        for needle in needles {
            for (shape, function) in [
                (LiteralMatch::Contains, "contains"),
                (LiteralMatch::StartsWith, "starts_with"),
                (LiteralMatch::EndsWith, "ends_with"),
            ] {
                let mut params = Vec::new();
                let sql = literal_sql("c", needle, shape, false, &mut params);
                let [param] = &params[..] else {
                    panic!("{params:?}")
                };
                let folded = format!("{function}(lower(c), lower(?))");
                assert_eq!(
                    rows(&sql, param),
                    rows(&folded, &SqlValue::Text(needle.into())),
                    "{needle:?} {sql}"
                );
            }
        }
    }
}
