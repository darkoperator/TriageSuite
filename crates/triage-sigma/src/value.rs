//! Matching one field value against the values a rule lists for it.

use std::borrow::Cow;

use aho_corasick::{AhoCorasick, Anchored, Input, MatchKind, StartKind};
use regex::{Regex, RegexBuilder};
use serde_yaml::Value;

use crate::prefilter::{rarity, PIECE};
use crate::FieldValue;

/// Compiled size allowed for one regular expression, rule-written or built
/// from a wildcard value.
const REGEX_SIZE_LIMIT: usize = 10 * (1 << 20);

/// Literal values from which one automaton is cheaper than a test each.
const AUTOMATON_THRESHOLD: usize = 8;

/// One value a rule compares a field against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Needle {
    Str(String),
    Int(i64),
    /// The field is absent or empty.
    Null,
}

impl TryFrom<&Value> for Needle {
    type Error = String;

    fn try_from(value: &Value) -> Result<Self, Self::Error> {
        match value {
            Value::Null => Ok(Needle::Null),
            Value::Bool(b) => Ok(Needle::Str(b.to_string())),
            Value::String(s) => Ok(Needle::Str(s.clone())),
            Value::Number(n) => match n.as_i64() {
                Some(i) => Ok(Needle::Int(i)),
                None if n.is_u64() => Ok(Needle::Str(n.to_string())),
                None => Err(format!("floating point value `{n}` is not supported")),
            },
            Value::Sequence(_) => Err("a value cannot be a list".into()),
            Value::Mapping(_) => Err("a value cannot be a mapping".into()),
            Value::Tagged(_) => Err("tagged values are not supported".into()),
        }
    }
}

#[derive(Debug, Clone)]
enum Test {
    Null,
    /// Text without wildcards; an open side may have anything next to it.
    Literal {
        text: String,
        open_start: bool,
        open_end: bool,
    },
    Pattern(Regex),
}

impl Test {
    fn matches(&self, value: Option<&str>) -> bool {
        match (self, value) {
            (Test::Null, value) => value.is_none_or(str::is_empty),
            (_, None) => false,
            (
                Test::Literal {
                    text,
                    open_start,
                    open_end,
                },
                Some(value),
            ) => match (open_start, open_end) {
                (false, false) => value == text,
                (false, true) => value.starts_with(text.as_str()),
                (true, false) => value.ends_with(text.as_str()),
                (true, true) => value.contains(text.as_str()),
            },
            (Test::Pattern(regex), Some(value)) => regex.is_match(value),
        }
    }
}

/// The values of one field in a detection, compiled with its modifiers.
#[derive(Debug, Clone)]
pub struct ValueMatcher {
    /// Compare the value as it is, without lowercasing it first.
    cased: bool,
    /// Every value must match, not any one.
    all: bool,
    tests: Vec<Test>,
    /// The literal values of a long list, searched for in one pass.
    automaton: Option<AhoCorasick>,
    /// The automaton's literals must be the whole value, not a part of it.
    whole: bool,
    /// See [`ValueMatcher::required`].
    required: Option<Vec<String>>,
}

#[derive(Default)]
struct Modifiers {
    contains: bool,
    startswith: bool,
    endswith: bool,
    all: bool,
    cased: bool,
    re: bool,
    ignore_case: bool,
    multi_line: bool,
    dot_all: bool,
}

impl Modifiers {
    fn parse(names: &[&str]) -> Result<Self, String> {
        let mut m = Modifiers::default();
        for &name in names {
            let flag = match name {
                "contains" => &mut m.contains,
                "startswith" => &mut m.startswith,
                "endswith" => &mut m.endswith,
                "all" => &mut m.all,
                "cased" => &mut m.cased,
                "re" => &mut m.re,
                "i" => &mut m.ignore_case,
                "m" => &mut m.multi_line,
                "s" => &mut m.dot_all,
                other => return Err(format!("unsupported modifier `{other}`")),
            };
            *flag = true;
        }
        if m.re && (m.contains || m.startswith || m.endswith || m.cased) {
            return Err(
                "modifier `re` cannot be combined with `contains`, `startswith`, `endswith` or `cased`"
                    .into(),
            );
        }
        if !m.re && (m.ignore_case || m.multi_line || m.dot_all) {
            return Err("modifiers `i`, `m` and `s` are only valid after `re`".into());
        }
        Ok(m)
    }
}

/// Compiles the values listed for one field. The error says what is wrong,
/// naming the modifier when one is unsupported.
pub fn compile_value(modifiers: &[&str], needles: Vec<Needle>) -> Result<ValueMatcher, String> {
    let m = Modifiers::parse(modifiers)?;
    if needles.is_empty() {
        return Err("the list of values is empty".into());
    }
    // A regular expression sets its own case rules, so it sees the value as is.
    let cased = m.cased || m.re;
    let whole = !m.contains;
    let mut tests = Vec::new();
    let mut literals = Vec::new();
    // For each value, text that has to occur where it matches; empty when
    // none is known.
    let mut required = Vec::new();
    for needle in needles {
        let text =
            match needle {
                Needle::Str(s) => s,
                Needle::Int(i) => i.to_string(),
                Needle::Null if m.contains || m.startswith || m.endswith || m.re => return Err(
                    "a null value cannot be used with `contains`, `startswith`, `endswith` or `re`"
                        .into(),
                ),
                Needle::Null => {
                    tests.push(Test::Null);
                    required.push(String::new());
                    continue;
                }
            };
        let (test, part) = if m.re {
            (Test::Pattern(regex(&text, &m)?), String::new())
        } else {
            let text = if cased {
                Cow::Borrowed(text.as_str())
            } else {
                fold(&text)
            };
            wildcard(&text, m.contains || m.endswith, m.contains || m.startswith)?
        };
        required.push(fold(&part).into_owned());
        match test {
            Test::Literal {
                text,
                open_start,
                open_end,
            } if open_start != whole && open_end != whole => literals.push(text),
            test => tests.push(test),
        }
    }

    let automaton = if literals.len() >= AUTOMATON_THRESHOLD {
        // Under `all` each literal has to be seen once, however often the
        // rule lists it.
        if m.all {
            literals.sort_unstable();
            literals.dedup();
        }
        Some(automaton(&literals, cased, whole && !m.all)?)
    } else {
        tests.extend(literals.into_iter().map(|text| Test::Literal {
            text,
            open_start: !whole,
            open_end: !whole,
        }));
        None
    };
    Ok(ValueMatcher {
        cased,
        all: m.all,
        tests,
        automaton,
        whole,
        required: if m.all {
            required
                .into_iter()
                .max_by_key(|text| rarity(text.as_bytes()))
                .filter(|text| text.len() >= PIECE)
                .map(|text| vec![text])
        } else {
            required
                .iter()
                .all(|text| text.len() >= PIECE)
                .then_some(required)
        },
    })
}

impl ValueMatcher {
    /// Lowercased texts of which at least one occurs in every value that
    /// matches, once that is lowercased too; `None` when a value has none, or
    /// one shorter than `PIECE`.
    pub(crate) fn required(&self) -> Option<&[String]> {
        self.required.as_deref()
    }

    /// Whether the field's value, `None` when the event has no such field,
    /// satisfies the list.
    pub fn matches(&self, v: Option<&FieldValue<'_>>) -> bool {
        let value: Option<Cow<'_, str>> = v.map(|v| match *v {
            FieldValue::Str(s) => Cow::Borrowed(s),
            FieldValue::Int(i) => Cow::Owned(i.to_string()),
        });
        // The automaton ignores ASCII case itself, so an ASCII value needs no
        // lowercased copy unless there are other tests to run.
        let value = value.as_deref().map(|value| {
            if self.cased || (self.tests.is_empty() && value.is_ascii()) {
                Cow::Borrowed(value)
            } else {
                fold(value)
            }
        });
        let value = value.as_deref();
        if self.all {
            let found = match (&self.automaton, value) {
                (Some(automaton), Some(value)) => found_each(automaton, value, self.whole),
                (Some(_), None) => false,
                (None, _) => true,
            };
            return found && self.tests.iter().all(|test| test.matches(value));
        }
        let found = match (&self.automaton, value) {
            (Some(automaton), Some(value)) if self.whole => automaton
                .find(Input::new(value).anchored(Anchored::Yes))
                .is_some_and(|found| found.end() == value.len()),
            (Some(automaton), Some(value)) => automaton.is_match(value),
            _ => false,
        };
        found || self.tests.iter().any(|test| test.matches(value))
    }
}

/// Whether every literal of the automaton occurs in the value, or with `whole`
/// is the value. Occurrences may overlap or lie inside one another.
fn found_each(automaton: &AhoCorasick, value: &str, whole: bool) -> bool {
    let mut seen = vec![false; automaton.patterns_len()];
    let mut missing = seen.len();
    // Overlapping search needs the default match kind, which `automaton` keeps
    // for every `all` list.
    for found in automaton.find_overlapping_iter(value) {
        if whole && (found.start() != 0 || found.end() != value.len()) {
            continue;
        }
        let seen = &mut seen[found.pattern().as_usize()];
        if !*seen {
            *seen = true;
            missing -= 1;
            if missing == 0 {
                return true;
            }
        }
    }
    false
}

/// Lowercases character by character, so that a letter folds the same wherever
/// it stands in a word.
pub(crate) fn fold(text: &str) -> Cow<'_, str> {
    if text.is_ascii() {
        if text.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(text.to_ascii_lowercase())
        } else {
            Cow::Borrowed(text)
        }
    } else {
        Cow::Owned(text.chars().flat_map(char::to_lowercase).collect())
    }
}

fn automaton(literals: &[String], cased: bool, anchored: bool) -> Result<AhoCorasick, String> {
    let mut builder = AhoCorasick::builder();
    builder.ascii_case_insensitive(!cased);
    if anchored {
        // The longest literal at the start is the only one that can be the
        // whole value.
        builder
            .start_kind(StartKind::Anchored)
            .match_kind(MatchKind::LeftmostLongest);
    }
    builder
        .build(literals)
        .map_err(|err| format!("cannot search for this list of values: {err}"))
}

/// A Sigma value: `*` is any run of characters, `?` any one, and a backslash
/// makes a following `*`, `?` or backslash literal. Comes with the rarest text
/// between wildcards, which every matching value contains.
fn wildcard(
    value: &str,
    mut open_start: bool,
    mut open_end: bool,
) -> Result<(Test, String), String> {
    enum Token {
        Char(char),
        One,
        Many,
    }

    let mut tokens = Vec::new();
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        tokens.push(match c {
            '*' => Token::Many,
            '?' => Token::One,
            '\\' => Token::Char(
                chars
                    .next_if(|next| matches!(next, '*' | '?' | '\\'))
                    .unwrap_or('\\'),
            ),
            c => Token::Char(c),
        });
    }

    // A `*` at either end only opens that side.
    let mut body = tokens.as_slice();
    while let [Token::Many, rest @ ..] = body {
        body = rest;
        open_start = true;
    }
    while let [rest @ .., Token::Many] = body {
        body = rest;
        open_end = true;
    }

    let literal: Option<String> = body
        .iter()
        .map(|token| match token {
            Token::Char(c) => Some(*c),
            Token::One | Token::Many => None,
        })
        .collect();
    if let Some(text) = literal {
        let part = text.clone();
        let test = Test::Literal {
            text,
            open_start,
            open_end,
        };
        return Ok((test, part));
    }
    let part = body
        .split(|token| !matches!(token, Token::Char(_)))
        .map(|run| {
            run.iter()
                .filter_map(|token| match token {
                    Token::Char(c) => Some(*c),
                    Token::One | Token::Many => None,
                })
                .collect::<String>()
        })
        .max_by_key(|text| rarity(text.as_bytes()))
        .unwrap_or_default();

    let mut pattern = String::from(if open_start { "" } else { "^" });
    for token in body {
        match token {
            Token::Char(c) => pattern.push_str(&regex::escape(c.encode_utf8(&mut [0; 4]))),
            Token::One => pattern.push('.'),
            Token::Many => pattern.push_str(".*"),
        }
    }
    if !open_end {
        pattern.push('$');
    }
    RegexBuilder::new(&pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .dot_matches_new_line(true)
        .build()
        .map(|regex| (Test::Pattern(regex), part))
        .map_err(|err| format!("wildcard value is too large: {err}"))
}

fn regex(pattern: &str, m: &Modifiers) -> Result<Regex, String> {
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .case_insensitive(m.ignore_case)
        .multi_line(m.multi_line)
        .dot_matches_new_line(m.dot_all)
        .build()
        .map_err(|err| format!("invalid regular expression: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strs(values: &[&str]) -> Vec<Needle> {
        values
            .iter()
            .map(|v| Needle::Str((*v).to_string()))
            .collect()
    }

    fn compile(modifiers: &[&str], values: &[&str]) -> ValueMatcher {
        compile_value(modifiers, strs(values)).expect("compiles")
    }

    fn hit(m: &ValueMatcher, s: &str) -> bool {
        m.matches(Some(&FieldValue::Str(s)))
    }

    #[test]
    fn contains_is_case_insensitive() {
        let m = compile(&["contains"], &["UNION SELECT"]);
        assert!(hit(&m, "x union select y"));
        assert!(!hit(&m, "union  select"));
        assert!(!m.matches(None));
        let m = compile(&["contains"], &["ÄRGER"]);
        assert!(hit(&m, "der ärger"));
        // Lowercasing is per character, so a final sigma is not special.
        let m = compile(&["contains"], &["ΟΔΟΣ"]);
        assert!(hit(&m, "οδοσ"));
        assert!(hit(&m, "ΟΔΟΣ"));
    }

    #[test]
    fn cased_is_not() {
        let m = compile(&["contains", "cased"], &["UNION"]);
        assert!(hit(&m, "a UNION b"));
        assert!(!hit(&m, "a union b"));
    }

    #[test]
    fn wildcards_and_escapes() {
        let m = compile(&[], &["*.aspx"]);
        assert!(hit(&m, "/a/b.ASPX"));
        assert!(!hit(&m, "/a/b.aspx.bak"));

        let m = compile(&[], &[r"a\*b"]);
        assert!(hit(&m, "a*b"));
        assert!(!hit(&m, "axb"));
        assert!(!hit(&m, "ab"));

        let m = compile(&[], &[r"a\?b"]);
        assert!(hit(&m, "a?b"));
        assert!(!hit(&m, "axb"));

        let m = compile(&[], &["a?c"]);
        assert!(hit(&m, "abc"));
        assert!(hit(&m, "aéc"));
        assert!(hit(&m, "a\nc"));
        assert!(!hit(&m, "ac"));
        assert!(!hit(&m, "abbc"));

        // `\\` is one backslash, and leaves the `*` after it a wildcard.
        let m = compile(&[], &[r"c:\\*"]);
        assert!(hit(&m, r"C:\windows"));
        assert!(!hit(&m, "c:windows"));
        // A backslash before anything else, or at the end, is itself.
        assert!(hit(&compile(&[], &[r"a\b"]), r"a\b"));
        assert!(hit(&compile(&[], &["a\\"]), "a\\"));

        // Regex syntax in a value is literal text.
        let m = compile(&[], &["(a.c)*[x]"]);
        assert!(hit(&m, "(a.c)--[x]"));
        assert!(!hit(&m, "(abc)--[x]"));

        let m = compile(&["contains"], &["a*b"]);
        assert!(hit(&m, "xx a--b yy"));
        assert!(!hit(&m, "b a"));

        let m = compile(&[], &["*"]);
        assert!(hit(&m, ""));
        assert!(!m.matches(None));
    }

    #[test]
    fn startswith_endswith() {
        let m = compile(&["startswith"], &["/Admin"]);
        assert!(hit(&m, "/admin/x"));
        assert!(!hit(&m, "/x/admin"));
        let m = compile(&["endswith"], &[".PHP"]);
        assert!(hit(&m, "/x.php"));
        assert!(!hit(&m, "/x.php?a"));
        let m = compile(&["startswith"], &["a?c"]);
        assert!(hit(&m, "abcd"));
        assert!(!hit(&m, "xabc"));
        let m = compile(&["endswith"], &["a?c"]);
        assert!(hit(&m, "xabc"));
        assert!(!hit(&m, "abcd"));
    }

    #[test]
    fn all_requires_every_needle() {
        let m = compile(&["contains", "all"], &["union", "select"]);
        assert!(hit(&m, "SELECT 1 UNION"));
        assert!(!hit(&m, "union only"));
        let many = ["a", "b", "c", "d", "e", "f", "g", "h"];
        let m = compile(&["contains", "all"], &many);
        assert!(hit(&m, "hgfedcba"));
        assert!(!hit(&m, "gfedcba"));
        let m = compile(&["contains"], &["union", "select"]);
        assert!(hit(&m, "union only"));
    }

    #[test]
    fn re_is_case_sensitive_unless_flagged() {
        assert!(!hit(&compile(&["re"], &["select"]), "SELECT"));
        assert!(hit(&compile(&["re"], &["select"]), "a select b"));
        assert!(hit(&compile(&["re", "i"], &["select"]), "SELECT"));
        assert!(hit(&compile(&["re"], &["(?i)select"]), "SELECT"));
        assert!(!hit(&compile(&["re"], &["^b$"]), "a\nb"));
        assert!(hit(&compile(&["re", "m"], &["^b$"]), "a\nb"));
        assert!(!hit(&compile(&["re"], &["a.b"]), "a\nb"));
        assert!(hit(&compile(&["re", "s"], &["a.b"]), "a\nb"));
        // A regex is not a wildcard pattern: `\*` stays as written.
        assert!(hit(&compile(&["re"], &[r"a\*b"]), "a*b"));
        assert!(compile(&["re"], &["^4"]).matches(Some(&FieldValue::Int(404))));
        let m = compile(&["re", "all"], &["a", "b"]);
        assert!(hit(&m, "ba"));
        assert!(!hit(&m, "a"));
    }

    #[test]
    fn bad_regex_is_an_error() {
        let err = compile_value(&["re"], strs(&["("])).unwrap_err();
        assert!(err.contains("regular expression"), "{err}");
        assert!(compile_value(&["re"], strs(&[r"\w{1000}{1000}"])).is_err());
        assert!(compile_value(&["re"], strs(&[&"(".repeat(100_000)])).is_err());
    }

    #[test]
    fn int_matches_int_and_text() {
        let m = compile_value(&[], vec![Needle::Int(404)]).unwrap();
        assert!(m.matches(Some(&FieldValue::Int(404))));
        assert!(hit(&m, "404"));
        assert!(!m.matches(Some(&FieldValue::Int(4040))));
        assert!(!hit(&m, "0404"));
        assert!(!m.matches(None));
        // A quoted number and a wildcard also match a numeric field.
        assert!(compile(&[], &["404"]).matches(Some(&FieldValue::Int(404))));
        assert!(compile(&[], &["5*"]).matches(Some(&FieldValue::Int(503))));
    }

    #[test]
    fn null_matches_absent_and_empty() {
        let m = compile_value(&[], vec![Needle::Null]).unwrap();
        assert!(m.matches(None));
        assert!(hit(&m, ""));
        assert!(!hit(&m, "-x"));
        assert!(!m.matches(Some(&FieldValue::Int(0))));
        let m = compile_value(&[], vec![Needle::Null, Needle::Str("x".into())]).unwrap();
        assert!(m.matches(None));
        assert!(hit(&m, "X"));
        assert!(!hit(&m, "y"));
    }

    #[test]
    fn unsupported_modifier_names_it() {
        for modifier in [
            "base64",
            "base64offset",
            "utf16",
            "utf16le",
            "utf16be",
            "wide",
            "cidr",
            "exists",
            "expand",
            "fieldref",
            "gt",
            "lt",
            "gte",
            "lte",
            "nonsense",
        ] {
            let err = compile_value(&["contains", modifier], strs(&["a"])).unwrap_err();
            assert!(err.contains(modifier), "{err}");
        }
    }

    #[test]
    fn meaningless_combinations_are_errors() {
        for modifiers in [
            &["i"][..],
            &["contains", "m"],
            &["s"],
            &["re", "contains"],
            &["startswith", "re"],
            &["re", "endswith"],
            &["re", "cased"],
        ] {
            assert!(
                compile_value(modifiers, strs(&["a"])).is_err(),
                "{modifiers:?}"
            );
        }
        for modifier in ["contains", "startswith", "endswith", "re"] {
            assert!(
                compile_value(&[modifier], vec![Needle::Null]).is_err(),
                "{modifier}"
            );
        }
        // An empty list would match nothing, or with `all` everything.
        assert!(compile_value(&["all"], Vec::new()).is_err());
    }

    #[test]
    fn needles_come_from_yaml_scalars() {
        let needle = |text: &str| {
            let value: serde_yaml::Value = serde_yaml::from_str(text).unwrap();
            Needle::try_from(&value)
        };
        assert_eq!(needle("abc"), Ok(Needle::Str("abc".into())));
        assert_eq!(needle("'404'"), Ok(Needle::Str("404".into())));
        assert_eq!(needle("404"), Ok(Needle::Int(404)));
        assert_eq!(needle("-1"), Ok(Needle::Int(-1)));
        assert_eq!(
            needle("18446744073709551615"),
            Ok(Needle::Str("18446744073709551615".into()))
        );
        assert_eq!(needle("true"), Ok(Needle::Str("true".into())));
        assert_eq!(needle("false"), Ok(Needle::Str("false".into())));
        assert_eq!(needle("null"), Ok(Needle::Null));
        for bad in ["1.5", ".nan", "[a]", "{a: b}", "!tag x"] {
            assert!(needle(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn many_literals_use_one_automaton_same_answers() {
        let needles = [
            "union select",
            "union all select",
            "' or '1'='1",
            "\" or \"\"=\"",
            "or 1=1",
            "and 1=1",
            "and 1=2",
            "order by 1",
            "group by 1",
            "information_schema",
            "xp_cmdshell",
            "sp_executesql",
            "sysobjects",
            "syscolumns",
            "@@version",
            "@@servername",
            "db_name(",
            "user_name(",
            "waitfor delay",
            "benchmark(",
            "sleep(",
            "pg_sleep",
            "load_file(",
            "into outfile",
            "into dumpfile",
            "concat(",
            "concat_ws(",
            "group_concat(",
            "char(",
            "nchar(",
            "cast(",
            "convert(",
            "extractvalue(",
            "updatexml(",
            "having 1=1",
            "drop table",
            "insert into",
            "delete from",
            "exec(",
            "ÜNION",
        ];
        assert_eq!(needles.len(), 40);
        let samples = [
            "",
            "union select",
            "UNION SELECT",
            "id=1 UnIoN AlL SeLeCt 2",
            "?q=' OR '1'='1",
            "x=1 or 1=1--",
            "SELECT @@VERSION",
            "a=WAITFOR DELAY '0:0:5'",
            "/search?q=union+station",
            "/index.html",
            "ünion",
            "préfixe ÜNION suffixe",
            "é XP_CMDSHELL é",
            "\u{212A}",
            "ſleep(1)",
            "sleep",
            "Sleep(10)",
            "nchar",
            "DROP TABLE users",
            "order by name",
        ];
        assert_eq!(samples.len(), 20);
        for modifiers in [
            &["contains"][..],
            &["contains", "cased"],
            &[],
            &["cased"],
            &["contains", "all"],
            &["contains", "all", "cased"],
            &["all"],
        ] {
            let fast = compile(modifiers, &needles);
            assert!(fast.automaton.is_some(), "{modifiers:?}");
            // One needle at a time is below the threshold: the naive path.
            let slow: Vec<ValueMatcher> =
                needles.iter().map(|n| compile(modifiers, &[n])).collect();
            assert!(slow.iter().all(|m| m.automaton.is_none()));
            // Every needle at once, then all but the last.
            let every = needles.join(" ");
            let short = needles[..39].join(" ");
            let all = modifiers.contains(&"all");
            for sample in samples
                .iter()
                .chain(&needles)
                .copied()
                .chain([every.as_str(), short.as_str()])
            {
                let expected = if all {
                    slow.iter().all(|m| hit(m, sample))
                } else {
                    slow.iter().any(|m| hit(m, sample))
                };
                assert_eq!(hit(&fast, sample), expected, "{modifiers:?} {sample:?}");
            }
        }
    }

    #[test]
    fn automaton_threshold_and_leftovers() {
        let mut needles = vec!["a0", "a1", "a2", "a3", "a4", "a5", "a6"];
        assert!(compile(&["contains"], &needles).automaton.is_none());
        needles.extend(["a7", "w?ld"]);
        let m = compile(&["contains"], &needles);
        assert!(m.automaton.is_some());
        assert!(hit(&m, "xx A7 xx"));
        assert!(hit(&m, "a wild one"));
        assert!(!hit(&m, "a8"));
        // Whole-value matching where one needle is a prefix of another.
        let m = compile(&[], &["a", "ab", "abc", "b", "c", "d", "e", "f"]);
        assert!(m.automaton.is_some());
        for yes in ["a", "AB", "abc"] {
            assert!(hit(&m, yes), "{yes}");
        }
        for no in ["abcd", "xa", "ac", ""] {
            assert!(!hit(&m, no), "{no}");
        }
    }

    #[test]
    fn automaton_all_counts_distinct_literals() {
        // Literals inside one another, and repeated in another case.
        let needles = ["ab", "abc", "bc", "b", "c", "a", "AB", "ab", "xyz"];
        let m = compile(&["contains", "all"], &needles);
        assert!(m.automaton.is_some());
        assert!(hit(&m, "abc xyz"));
        assert!(hit(&m, "XYZ ABC"));
        assert!(!hit(&m, "abc"));
        assert!(!hit(&m, "ab ab ab ab ab ab ab ab xyz"));
        assert!(!m.matches(None));
        // A wildcard value beside the automaton is still required.
        let mut mixed = needles.to_vec();
        mixed.push("q?q");
        let m = compile(&["contains", "all"], &mixed);
        assert!(hit(&m, "abc xyz qqq"));
        assert!(!hit(&m, "abc xyz"));
        assert!(!hit(&m, "qqq"));
        // Whole-value `all` holds only when the values are one and the same.
        let same = ["a", "A", "a", "A", "a", "A", "a", "A"];
        let m = compile(&["all"], &same);
        assert!(m.automaton.is_some());
        assert!(hit(&m, "a"));
        assert!(!hit(&m, "aa"));
        for modifiers in [&["contains", "all"][..], &["all"]] {
            let m = compile(modifiers, &[""; 8]);
            assert!(m.automaton.is_some());
            assert!(hit(&m, ""), "{modifiers:?}");
            assert!(!m.matches(None));
        }
    }

    #[test]
    fn integers_are_their_decimal_text_under_string_modifiers() {
        let int = |modifiers: &[&str], i| compile_value(modifiers, vec![Needle::Int(i)]).unwrap();
        let m = int(&["contains"], 40);
        assert!(m.matches(Some(&FieldValue::Int(404))));
        assert!(hit(&m, "1404"));
        assert!(!int(&[], 404).matches(Some(&FieldValue::Int(14040))));
        assert!(compile_value(&["contains"], vec![Needle::Null]).is_err());
    }

    #[test]
    fn hostile_values_do_not_panic() {
        let long = "%".repeat(1 << 20);
        let many = ["%", "%4", "a", "b", "c", "d", "e", "f"];
        for m in [
            compile(&["contains"], &many),
            compile(&[], &many),
            compile(&["contains", "all"], &many),
            compile(&["all"], &many),
            compile(&[], &["*a*a*a*a*a*b"]),
        ] {
            for value in ["", "%", "%4", long.as_str()] {
                hit(&m, value);
            }
        }
    }
}
