//! Loading Sigma rule documents from YAML text.

use std::fmt;
use std::path::PathBuf;

use serde::Deserialize;
use serde_yaml::{Mapping, Value};

use crate::Level;

/// The descriptive part of a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleMeta {
    pub id: String,
    pub title: String,
    pub status: Option<String>,
    pub level: Level,
    pub tags: Vec<String>,
    pub description: Option<String>,
    pub references: Vec<String>,
    pub author: Option<String>,
    pub falsepositives: Vec<String>,
}

/// A webserver rule as loaded, before its detection is compiled.
#[derive(Debug, Clone, PartialEq)]
pub struct Rule {
    pub meta: RuleMeta,
    /// The `detection` mapping as written, `condition` key included.
    pub detection: Mapping,
    /// `detection.condition`; a single string becomes one element.
    pub condition: Vec<String>,
    pub origin: RuleOrigin,
}

/// Where a rule came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleOrigin {
    BuiltinSigmaHq,
    BuiltinSuite,
    Analyst(PathBuf),
}

impl fmt::Display for RuleOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RuleOrigin::BuiltinSigmaHq => f.write_str("builtin:sigmahq"),
            RuleOrigin::BuiltinSuite => f.write_str("builtin:suite"),
            RuleOrigin::Analyst(path) => write!(f, "{}", path.display()),
        }
    }
}

/// Why a document could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadError {
    pub file: String,
    /// The rule's title, else its id, when the document has either.
    pub rule: Option<String>,
    pub message: String,
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.rule {
            Some(rule) => write!(f, "{}: {rule}: {}", self.file, self.message),
            None => write!(f, "{}: {}", self.file, self.message),
        }
    }
}

impl std::error::Error for LoadError {}

/// One loaded document.
#[derive(Debug, Clone, PartialEq)]
// Loading happens once and there are few documents, so the size gap between the
// variants costs nothing worth the indirection of boxing the rule.
#[allow(clippy::large_enum_variant)]
pub enum Parsed {
    Rule(Rule),
    /// A Sigma rule for a log source other than `category: webserver`.
    Skipped {
        file: String,
        title: String,
        logsource: String,
    },
}

/// Loads every document of a YAML file. Empty documents are ignored.
///
/// Reading stops at the first document that is not valid YAML: the parser
/// cannot resume after a syntax error.
pub fn parse_documents(
    text: &str,
    origin: RuleOrigin,
    file: &str,
) -> Vec<Result<Parsed, LoadError>> {
    let mut out = Vec::new();
    for document in serde_yaml::Deserializer::from_str(text) {
        match Value::deserialize(document) {
            Ok(Value::Null) => {}
            Ok(value) => out.push(parse_document(&value, &origin, file)),
            Err(err) => {
                out.push(Err(LoadError {
                    file: file.to_string(),
                    rule: None,
                    message: format!("invalid YAML: {err}"),
                }));
                // Asking for another document after a syntax error is not safe.
                break;
            }
        }
    }
    out
}

fn parse_document(value: &Value, origin: &RuleOrigin, file: &str) -> Result<Parsed, LoadError> {
    let title = value.get("title").and_then(scalar);
    let id = value.get("id").and_then(scalar);
    let fail = |message: String| LoadError {
        file: file.to_string(),
        rule: title.clone().or_else(|| id.clone()),
        message,
    };

    if !value.is_mapping() {
        return Err(fail("not a Sigma rule: document is not a mapping".into()));
    }
    if matches!(
        value.get("action").and_then(Value::as_str),
        Some("global" | "repeat")
    ) {
        return Err(fail("rule collections are not supported".into()));
    }
    if value.get("correlation").is_some() {
        return Err(fail("correlation rules are not supported".into()));
    }
    let detection = match value.get("detection") {
        Some(Value::Mapping(mapping)) => mapping,
        Some(_) => return Err(fail("detection is not a mapping".into())),
        None => return Err(fail("rule has no detection".into())),
    };

    // Decided before id, level and condition are required: another tool's rule
    // is skipped even if it would not load here.
    let logsource = value.get("logsource");
    let webserver = logsource
        .and_then(|l| l.get("category"))
        .and_then(Value::as_str)
        .is_some_and(|c| c.eq_ignore_ascii_case("webserver"));
    if !webserver {
        return Ok(Parsed::Skipped {
            file: file.to_string(),
            title: title.or(id).unwrap_or_else(|| "(untitled)".into()),
            logsource: describe_logsource(logsource),
        });
    }

    let string = |field| optional_string(value, field).map_err(fail);
    let strings = |field| string_list(value, field).map_err(fail);
    let Some(title_text) = string("title")?.filter(|t| !t.is_empty()) else {
        return Err(fail("rule has no title".into()));
    };
    let Some(id_text) = string("id")?.filter(|i| !i.is_empty()) else {
        return Err(fail("rule has no id".into()));
    };
    let level = match string("level")? {
        Some(level) => level
            .parse::<Level>()
            .map_err(|err| fail(err.to_string()))?,
        None => return Err(fail("rule has no level".into())),
    };
    let condition = match detection.get("condition") {
        Some(Value::String(one)) => vec![one.clone()],
        Some(Value::Sequence(many)) => many
            .iter()
            .map(|c| c.as_str().map(str::to_string))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| fail("condition is not a string or a list of strings".into()))?,
        Some(_) => {
            return Err(fail(
                "condition is not a string or a list of strings".into(),
            ))
        }
        None => return Err(fail("rule has no condition".into())),
    };
    if condition.is_empty() || condition.iter().any(|c| c.trim().is_empty()) {
        return Err(fail("condition is empty".into()));
    }

    Ok(Parsed::Rule(Rule {
        meta: RuleMeta {
            id: id_text,
            title: title_text,
            status: string("status")?,
            level,
            tags: strings("tags")?,
            description: string("description")?,
            references: strings("references")?,
            author: string("author")?,
            falsepositives: strings("falsepositives")?,
        },
        detection: detection.clone(),
        condition,
        origin: origin.clone(),
    }))
}

/// A non-empty string, number or boolean as text.
fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// An optional string field. Absent and null are both "not given"; any other
/// type is an error rather than a value quietly lost.
fn optional_string(rule: &Value, field: &str) -> Result<Option<String>, String> {
    match rule.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("{field} is not a string")),
    }
}

/// An optional list of strings; a lone string counts as a list of one.
fn string_list(rule: &Value, field: &str) -> Result<Vec<String>, String> {
    let malformed = || format!("{field} is not a string or a list of strings");
    match rule.get(field) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::String(one)) => Ok(vec![one.clone()]),
        Some(Value::Sequence(items)) => items
            .iter()
            .map(|item| item.as_str().map(str::to_string).ok_or_else(malformed))
            .collect(),
        Some(_) => Err(malformed()),
    }
}

fn describe_logsource(logsource: Option<&Value>) -> String {
    let parts: Vec<String> = ["category", "product", "service"]
        .iter()
        .filter_map(|key| {
            let value = logsource?.get(key).and_then(scalar)?;
            Some(format!("{key}: {value}"))
        })
        .collect();
    if parts.is_empty() {
        "none".into()
    } else {
        parts.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Level;

    const MINIMAL: &str = "\
title: Test Rule
id: 11111111-1111-1111-1111-111111111111
status: test
description: A rule for tests
author: Tester
date: 2026-01-01
modified: 2026-01-02
references:
    - https://example.com/a
tags:
    - attack.t1190
    - attack.initial_access
logsource:
    category: webserver
detection:
    selection:
        cs-uri-query|contains: 'cmd='
    condition: selection
falsepositives:
    - Scanners
level: medium
";

    fn parse(text: &str) -> Vec<Result<Parsed, LoadError>> {
        parse_documents(text, RuleOrigin::BuiltinSuite, "rules/test.yml")
    }

    fn one_rule(text: &str) -> Rule {
        let mut out = parse(text);
        assert_eq!(out.len(), 1, "{out:?}");
        match out.remove(0) {
            Ok(Parsed::Rule(rule)) => rule,
            other => panic!("expected a rule, got {other:?}"),
        }
    }

    fn one_error(text: &str) -> LoadError {
        let mut out = parse(text);
        assert_eq!(out.len(), 1, "{out:?}");
        out.remove(0).expect_err("expected a load error")
    }

    fn without(line_start: &str) -> String {
        MINIMAL
            .lines()
            .filter(|l| !l.starts_with(line_start))
            .map(|l| format!("{l}\n"))
            .collect()
    }

    #[test]
    fn loads_metadata_and_detection() {
        let rule = one_rule(MINIMAL);
        assert_eq!(rule.meta.id, "11111111-1111-1111-1111-111111111111");
        assert_eq!(rule.meta.title, "Test Rule");
        assert_eq!(rule.meta.status.as_deref(), Some("test"));
        assert_eq!(rule.meta.level, Level::Medium);
        assert_eq!(rule.meta.tags, ["attack.t1190", "attack.initial_access"]);
        assert_eq!(rule.meta.description.as_deref(), Some("A rule for tests"));
        assert_eq!(rule.meta.references, ["https://example.com/a"]);
        assert_eq!(rule.meta.author.as_deref(), Some("Tester"));
        assert_eq!(rule.meta.falsepositives, ["Scanners"]);
        assert_eq!(rule.condition, ["selection"]);
        assert!(rule.detection.contains_key("selection"));
        assert_eq!(rule.origin, RuleOrigin::BuiltinSuite);
    }

    #[test]
    fn condition_list_is_kept_in_order() {
        let text = MINIMAL.replace(
            "condition: selection",
            "condition:\n        - selection\n        - not selection",
        );
        assert_eq!(one_rule(&text).condition, ["selection", "not selection"]);
    }

    #[test]
    fn missing_level_is_an_error() {
        let err = one_error(&without("level:"));
        assert_eq!(err.message, "rule has no level");
        assert_eq!(
            err.to_string(),
            "rules/test.yml: Test Rule: rule has no level"
        );
    }

    #[test]
    fn unknown_level_is_an_error() {
        let err = one_error(&MINIMAL.replace("level: medium", "level: severe"));
        assert_eq!(err.message, "unknown level `severe`");
    }

    #[test]
    fn missing_id_is_an_error() {
        let err = one_error(&without("id:"));
        assert_eq!(err.message, "rule has no id");
        assert_eq!(err.rule.as_deref(), Some("Test Rule"));
    }

    #[test]
    fn missing_detection_is_an_error_naming_file() {
        let err = one_error("title: Not a rule\nname: CI\non: push\n");
        assert_eq!(err.file, "rules/test.yml");
        assert_eq!(
            err.to_string(),
            "rules/test.yml: Not a rule: rule has no detection"
        );
    }

    #[test]
    fn other_logsource_is_skipped() {
        let text = MINIMAL.replace("category: webserver", "product: windows");
        match parse(&text).as_slice() {
            [Ok(Parsed::Skipped {
                file,
                title,
                logsource,
            })] => {
                assert_eq!(file, "rules/test.yml");
                assert_eq!(title, "Test Rule");
                assert_eq!(logsource, "product: windows");
            }
            other => panic!("expected skipped, got {other:?}"),
        }
    }

    #[test]
    fn webserver_category_any_product_is_kept() {
        let text = MINIMAL.replace(
            "category: webserver",
            "category: webserver\n    product: apache",
        );
        assert_eq!(one_rule(&text).meta.title, "Test Rule");
    }

    #[test]
    fn correlation_rule_is_an_error() {
        let err =
            one_error("title: Many\nid: x\ncorrelation:\n    type: event_count\n    rules: [a]\n");
        assert_eq!(err.message, "correlation rules are not supported");
    }

    #[test]
    fn rule_collections_are_errors() {
        for action in ["global", "repeat"] {
            let out = parse(&format!("action: {action}\n---\n{MINIMAL}"));
            assert_eq!(out.len(), 2, "{out:?}");
            let err = out[0].as_ref().expect_err("collection");
            assert_eq!(err.message, "rule collections are not supported");
            assert!(matches!(out[1], Ok(Parsed::Rule(_))));
        }
    }

    #[test]
    fn multiple_documents_and_empty_ones() {
        let out = parse(&format!("---\n{MINIMAL}---\n{MINIMAL}---\n"));
        assert_eq!(out.len(), 2, "{out:?}");
        assert!(out.iter().all(|r| matches!(r, Ok(Parsed::Rule(_)))));
        assert!(parse("").is_empty());
        assert!(parse("# only a comment\n").is_empty());
    }

    #[test]
    fn bad_yaml_is_one_error_and_stops() {
        let deep = format!("a: {}{}", "[".repeat(10_000), "]".repeat(10_000));
        for bad in [
            "title: [unclosed",
            "\tx: 1",
            "a: 1\na: 2\n",
            "a: *nowhere",
            "just a string",
            "%",
            deep.as_str(),
        ] {
            let err = one_error(bad);
            assert_eq!(err.file, "rules/test.yml");
            assert!(!err.message.is_empty());
        }
        let out = parse(&format!("{MINIMAL}---\ntitle: [unclosed\n---\n{MINIMAL}"));
        assert_eq!(out.len(), 2, "{out:?}");
        assert!(out[1].is_err());
    }

    #[test]
    fn invalid_list_entry_is_an_error_naming_the_field() {
        for (from, to, field) in [
            ("- attack.initial_access", "- {unexpected: value}", "tags"),
            ("- attack.initial_access", "- 7", "tags"),
            ("- attack.initial_access", "-", "tags"),
            ("- https://example.com/a", "- [nested]", "references"),
            ("- Scanners", "- true", "falsepositives"),
        ] {
            let err = one_error(&MINIMAL.replace(from, to));
            assert_eq!(
                err.message,
                format!("{field} is not a string or a list of strings"),
                "{to}"
            );
            assert_eq!(err.rule.as_deref(), Some("Test Rule"));
        }
    }

    #[test]
    fn non_string_scalar_field_is_an_error_naming_the_field() {
        for (from, to, field) in [
            ("title: Test Rule", "title: 5", "title"),
            ("id: 11111111-1111-1111-1111-111111111111", "id: [a]", "id"),
            ("status: test", "status: true", "status"),
            (
                "description: A rule for tests",
                "description: {a: b}",
                "description",
            ),
            ("author: Tester", "author: [Tester]", "author"),
            ("level: medium", "level: 3", "level"),
        ] {
            let err = one_error(&MINIMAL.replace(from, to));
            assert_eq!(err.message, format!("{field} is not a string"), "{to}");
        }
        let err = one_error(&MINIMAL.replace("tags:\n", "tags: 5\nx:\n"));
        assert_eq!(err.message, "tags is not a string or a list of strings");
    }

    #[test]
    fn absent_or_null_optional_metadata_is_accepted() {
        let text = MINIMAL
            .replace("status: test", "status:")
            .replace("author: Tester\n", "")
            .replace(
                "falsepositives:\n    - Scanners",
                "falsepositives: Scanners",
            );
        let meta = one_rule(&text).meta;
        assert_eq!(meta.status, None);
        assert_eq!(meta.author, None);
        assert_eq!(meta.falsepositives, ["Scanners"]);
    }

    #[test]
    fn empty_condition_is_an_error() {
        for condition in [
            "''",
            "'   '",
            "[]",
            "['']",
            "[\"  \\t\"]",
            "[selection, '']",
        ] {
            let text = MINIMAL.replace("condition: selection", &format!("condition: {condition}"));
            assert_eq!(
                one_error(&text).message,
                "condition is empty",
                "{condition}"
            );
        }
    }

    #[test]
    fn origin_displays() {
        assert_eq!(RuleOrigin::BuiltinSigmaHq.to_string(), "builtin:sigmahq");
        assert_eq!(RuleOrigin::BuiltinSuite.to_string(), "builtin:suite");
        let path = std::path::PathBuf::from("my/rule.yml");
        assert_eq!(RuleOrigin::Analyst(path).to_string(), "my/rule.yml");
    }

    #[test]
    fn level_orders_and_parses() {
        assert_eq!("HIGH".parse::<Level>(), Ok(Level::High));
        assert!(Level::Informational < Level::Low);
        assert!(Level::Low < Level::Medium);
        assert!(Level::Medium < Level::High);
        assert!(Level::High < Level::Critical);
        assert!("severe".parse::<Level>().is_err());
        assert_eq!(Level::Critical.to_string(), "critical");
        assert_eq!(
            serde_json::to_string(&Level::Informational).unwrap(),
            "\"informational\""
        );
    }
}
