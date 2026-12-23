//! Compiling a rule and evaluating it against events.

use std::borrow::Cow;
use std::cell::OnceCell;

use serde_yaml::{Mapping, Value};

use crate::prefilter::{rarity, Gate, PIECE};
use crate::{
    compile_value, parse_condition, percent_decode, resolve_field, Event, Expr, FieldKey,
    FieldValue, LoadError, Needle, Pattern, Rule, RuleMeta, RuleOrigin, ValueMatcher,
};

/// A rule ready to be evaluated.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub meta: RuleMeta,
    pub origin: RuleOrigin,
    /// The distinct fields the rule tests; a [`FieldTest`] refers to one by index.
    fields: Vec<FieldKey>,
    selections: Vec<Selection>,
    condition: Node,
}

/// Why a rule matched an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// The search identifiers that made the condition true, as `name:field`
    /// for each field tested, with the field as the rule spells it, or `name`
    /// for keywords. Empty when the condition holds only because of a `not`.
    pub selections: Vec<String>,
    /// The rule matched only once values were percent-decoded.
    pub decoded: bool,
}

/// One search identifier: true when the keywords or any of the maps match.
#[derive(Debug, Clone)]
struct Selection {
    name: String,
    keywords: Option<ValueMatcher>,
    /// Every test of a map has to match.
    maps: Vec<Vec<FieldTest>>,
}

#[derive(Debug, Clone)]
struct FieldTest {
    /// `name:field`, as reported in [`Hit::selections`].
    label: String,
    field: usize,
    matcher: ValueMatcher,
}

/// A condition with its identifiers resolved to indexes into the selections.
#[derive(Debug, Clone)]
enum Node {
    Selection(usize),
    Not(Box<Node>),
    And(Vec<Node>),
    Or(Vec<Node>),
}

/// Compiles a loaded rule. Anything that cannot be evaluated is an error naming
/// the rule and where it came from.
pub fn compile(rule: Rule) -> Result<CompiledRule, LoadError> {
    let Rule {
        meta,
        detection,
        condition,
        origin,
    } = rule;
    match compile_detection(&detection, &condition) {
        Ok((fields, selections, condition)) => Ok(CompiledRule {
            meta,
            origin,
            fields,
            selections,
            condition,
        }),
        Err(message) => Err(LoadError {
            file: origin.to_string(),
            rule: Some(meta.title),
            message,
        }),
    }
}

type Compiled = (Vec<FieldKey>, Vec<Selection>, Node);

fn compile_detection(detection: &Mapping, conditions: &[String]) -> Result<Compiled, String> {
    let mut fields = Vec::new();
    let mut selections = Vec::new();
    let mut names = Vec::new();
    for (name, value) in detection {
        let name = name.as_str().ok_or("search identifier is not a string")?;
        match name {
            "condition" => continue,
            // Not a selection: it limits an aggregation, and those are not
            // supported either.
            "timeframe" => return Err("timeframe is not supported".into()),
            _ => {}
        }
        let selection =
            compile_selection(name, value, &mut fields).map_err(|err| format!("{name}: {err}"))?;
        selections.push(selection);
        names.push(name.to_string());
    }
    let alternatives = conditions
        .iter()
        .map(|text| parse_condition(text, &names))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("condition: {err}"))?;
    let condition = resolve(&Expr::Or(alternatives), &names)?;
    Ok((fields, selections, condition))
}

fn compile_selection(
    name: &str,
    value: &Value,
    fields: &mut Vec<FieldKey>,
) -> Result<Selection, String> {
    let items = match value {
        Value::Null => &[],
        Value::Sequence(items) => items.as_slice(),
        single => std::slice::from_ref(single),
    };
    let mut keywords = Vec::new();
    let mut maps = Vec::new();
    for item in items {
        match item {
            // An empty map would match every event.
            Value::Mapping(map) if map.is_empty() => {
                return Err("search identifier is empty".into());
            }
            Value::Mapping(map) => maps.push(
                map.iter()
                    .map(|(key, value)| compile_field(name, key, value, fields))
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            keyword => keywords.push(Needle::try_from(keyword)?),
        }
    }
    if keywords.is_empty() && maps.is_empty() {
        return Err("search identifier is empty".into());
    }
    let keywords = if keywords.is_empty() {
        None
    } else {
        Some(compile_value(&["contains"], keywords)?)
    };
    Ok(Selection {
        name: name.to_string(),
        keywords,
        maps,
    })
}

fn compile_field(
    selection: &str,
    key: &Value,
    value: &Value,
    fields: &mut Vec<FieldKey>,
) -> Result<FieldTest, String> {
    let key = key.as_str().ok_or("field name is not a string")?;
    let mut parts = key.split('|');
    let field = parts.next().unwrap_or_default();
    let modifiers: Vec<&str> = parts.collect();
    if field.is_empty() && !modifiers.is_empty() {
        return Err(format!("`{key}` has no field name"));
    }
    let resolved = resolve_field(field)?;
    let index = fields
        .iter()
        .position(|known| *known == resolved)
        .unwrap_or_else(|| {
            fields.push(resolved);
            fields.len() - 1
        });
    let needles = match value {
        Value::Sequence(values) => values.iter().map(Needle::try_from).collect(),
        single => Needle::try_from(single).map(|needle| vec![needle]),
    };
    let matcher = needles
        .and_then(|needles| compile_value(&modifiers, needles))
        .map_err(|err| format!("{field}: {err}"))?;
    Ok(FieldTest {
        label: format!("{selection}:{field}"),
        field: index,
        matcher,
    })
}

/// The parser bounds how deep an expression nests, and so this recursion and
/// those of the evaluation.
fn resolve(expr: &Expr, names: &[String]) -> Result<Node, String> {
    let all = |terms: &[Expr]| {
        terms
            .iter()
            .map(|term| resolve(term, names))
            .collect::<Result<Vec<_>, _>>()
    };
    let matching = |pattern: &Pattern| {
        (0..names.len())
            .filter(|&i| pattern.matches(&names[i]))
            .map(Node::Selection)
            .collect()
    };
    Ok(match expr {
        Expr::Ident(name) => Node::Selection(
            names
                .iter()
                .position(|known| known == name)
                .ok_or_else(|| format!("condition: unknown identifier `{name}`"))?,
        ),
        Expr::Not(inner) => Node::Not(Box::new(resolve(inner, names)?)),
        Expr::And(terms) => Node::And(all(terms)?),
        Expr::Or(terms) => Node::Or(all(terms)?),
        Expr::OneOf(pattern) => Node::Or(matching(pattern)),
        Expr::AllOf(pattern) => Node::And(matching(pattern)),
    })
}

impl CompiledRule {
    /// Literals of which an event has to hold at least one for the rule to
    /// match; `None` when there is no telling.
    pub(crate) fn gate(&self) -> Option<Gate> {
        self.node_gate(&self.condition)
    }

    fn node_gate(&self, node: &Node) -> Option<Gate> {
        match node {
            Node::Selection(index) => {
                let selection = &self.selections[*index];
                let keywords = selection
                    .keywords
                    .iter()
                    .map(|matcher| matcher.required().map(<[String]>::to_vec));
                let maps = selection
                    .maps
                    .iter()
                    .map(|map| rarest(map.iter().map(|test| self.test_gate(test))));
                any_of(keywords.chain(maps))
            }
            Node::Not(_) => None,
            Node::And(terms) => rarest(terms.iter().map(|term| self.node_gate(term))),
            Node::Or(terms) => any_of(terms.iter().map(|term| self.node_gate(term))),
        }
    }

    fn test_gate(&self, test: &FieldTest) -> Option<Gate> {
        let literals = test.matcher.required()?;
        if self.fields[test.field] != FieldKey::CsUri {
            return Some(literals.to_vec());
        }
        // The `?` of a URI joined from stem and query is not in the line.
        literals
            .iter()
            .map(|text| {
                text.split('?')
                    .max_by_key(|part| rarity(part.as_bytes()))
                    .filter(|part| part.len() >= PIECE)
                    .map(str::to_string)
            })
            .collect()
    }

    /// Matches the rule against an event: as logged and, if that fails and a
    /// tested value holds an escape, again with values percent-decoded. An
    /// escape is a `%`, or also a `+` in a field where that stands for a space.
    ///
    /// The second time each value is tested both ways, so a filter that
    /// matches the value as logged keeps filtering.
    pub fn evaluate(&self, e: &dyn Event) -> Option<Hit> {
        let logged = View {
            rule: self,
            event: e,
            decoded: None,
        };
        if logged.holds(&self.condition) {
            return Some(logged.hit());
        }
        if !self.tests_an_escape(e) {
            return None;
        }
        let decoded = View {
            decoded: Some(Decoded {
                fields: vec![OnceCell::new(); self.fields.len()],
                raw_line: OnceCell::new(),
            }),
            ..logged
        };
        decoded.holds(&self.condition).then(|| decoded.hit())
    }

    fn tests_an_escape(&self, event: &dyn Event) -> bool {
        self.fields.iter().any(|key| {
            matches!(event.field(key), Some(FieldValue::Str(value))
                if value.contains('%') || (plus_is_space(key) && value.contains('+')))
        }) || (self.selections.iter().any(|s| s.keywords.is_some())
            && event.raw_line().contains('%'))
    }
}

/// The gate of terms that all have to match: any one of theirs will do, and
/// the one least likely to let an event through is taken.
fn rarest(gates: impl Iterator<Item = Option<Gate>>) -> Option<Gate> {
    gates.flatten().max_by_key(|gate| {
        gate.iter()
            .map(|literal| rarity(literal.as_bytes()))
            .min()
            .unwrap_or(usize::MAX)
    })
}

/// The gate of terms of which one has to match: all of theirs together, so
/// each must have one.
fn any_of(gates: impl Iterator<Item = Option<Gate>>) -> Option<Gate> {
    let gates: Option<Vec<Gate>> = gates.collect();
    gates.map(|gates| gates.concat())
}

/// Values decoded so far, each at most once per evaluation; `None` for one
/// that holds no escape.
struct Decoded<'e> {
    fields: Vec<OnceCell<Option<Cow<'e, str>>>>,
    raw_line: OnceCell<Option<Cow<'e, str>>>,
}

/// An event as one evaluation of a rule sees it.
struct View<'e> {
    rule: &'e CompiledRule,
    event: &'e dyn Event,
    /// Set when values are tested percent-decoded as well as logged.
    decoded: Option<Decoded<'e>>,
}

impl<'e> View<'e> {
    fn holds(&self, node: &Node) -> bool {
        match node {
            Node::Selection(index) => {
                let selection = &self.rule.selections[*index];
                self.keywords_match(selection)
                    || selection.maps.iter().any(|map| self.map_matches(map))
            }
            Node::Not(inner) => !self.holds(inner),
            Node::And(terms) => terms.iter().all(|term| self.holds(term)),
            Node::Or(terms) => terms.iter().any(|term| self.holds(term)),
        }
    }

    fn keywords_match(&self, selection: &Selection) -> bool {
        let Some(matcher) = &selection.keywords else {
            return false;
        };
        let line = self.event.raw_line();
        matcher.matches(Some(&FieldValue::Str(line)))
            || self
                .decoded
                .as_ref()
                .is_some_and(|decoded| matches_decoded(matcher, &decoded.raw_line, line, false))
    }

    fn map_matches(&self, map: &[FieldTest]) -> bool {
        map.iter().all(|test| {
            let key = &self.rule.fields[test.field];
            let value = self.event.field(key);
            if test.matcher.matches(value.as_ref()) {
                return true;
            }
            let (Some(decoded), Some(FieldValue::Str(text))) = (&self.decoded, value) else {
                return false;
            };
            matches_decoded(
                &test.matcher,
                &decoded.fields[test.field],
                text,
                plus_is_space(key),
            )
        })
    }

    /// The hit to report, given that the condition holds.
    fn hit(&self) -> Hit {
        let mut selections = Vec::new();
        self.name_matches(&self.rule.condition, &mut selections);
        Hit {
            selections,
            decoded: self.decoded.is_some(),
        }
    }

    /// Adds what matched in the parts of a true `node` that made it true.
    fn name_matches(&self, node: &Node, out: &mut Vec<String>) {
        let mut add = |label: &String| {
            if !out.contains(label) {
                out.push(label.clone());
            }
        };
        match node {
            Node::Selection(index) => {
                let selection = &self.rule.selections[*index];
                if self.keywords_match(selection) {
                    add(&selection.name);
                }
                for map in &selection.maps {
                    if self.map_matches(map) {
                        map.iter().for_each(|test| add(&test.label));
                    }
                }
            }
            Node::Not(_) => {}
            Node::And(terms) | Node::Or(terms) => {
                for term in terms {
                    if self.holds(term) {
                        self.name_matches(term, out);
                    }
                }
            }
        }
    }
}

/// Tests a value percent-decoded, decoding it into `cell` the first time.
fn matches_decoded<'e>(
    matcher: &ValueMatcher,
    cell: &OnceCell<Option<Cow<'e, str>>>,
    text: &'e str,
    plus_as_space: bool,
) -> bool {
    cell.get_or_init(|| percent_decode(text, plus_as_space))
        .as_deref()
        .is_some_and(|decoded| matcher.matches(Some(&FieldValue::Str(decoded))))
}

/// Whether a `+` in the field stands for a space: in a query by URL encoding,
/// in the user agent and referer because IIS logs their spaces that way.
fn plus_is_space(key: &FieldKey) -> bool {
    matches!(
        key,
        FieldKey::CsUriQuery | FieldKey::CsUri | FieldKey::CsUserAgent | FieldKey::CsReferer
    )
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::PathBuf;

    use super::*;
    use crate::{header_name, parse_documents, Parsed};

    enum Logged {
        Str(String),
        Int(i64),
    }

    #[derive(Default)]
    struct TestEvent {
        fields: HashMap<FieldKey, Logged>,
        raw: String,
    }

    impl TestEvent {
        fn raw(line: &str) -> Self {
            TestEvent {
                raw: line.into(),
                ..Self::default()
            }
        }

        fn with(mut self, key: FieldKey, value: &str) -> Self {
            self.fields.insert(key, Logged::Str(value.into()));
            self
        }

        fn status(mut self, status: i64) -> Self {
            self.fields.insert(FieldKey::ScStatus, Logged::Int(status));
            self
        }

        fn query(query: &str) -> Self {
            Self::default().with(FieldKey::CsUriQuery, query)
        }
    }

    impl Event for TestEvent {
        fn field(&self, key: &FieldKey) -> Option<FieldValue<'_>> {
            let logged = self.fields.get(key).or_else(|| match key {
                FieldKey::Other(name) => {
                    let bare = header_name(name)?.to_string();
                    self.fields.get(&FieldKey::Other(bare))
                }
                _ => None,
            })?;
            Some(match logged {
                Logged::Str(s) => FieldValue::Str(s),
                Logged::Int(i) => FieldValue::Int(*i),
            })
        }

        fn raw_line(&self) -> &str {
            &self.raw
        }
    }

    /// Compiles a rule from the lines of its `detection`.
    fn try_rule(detection: &str) -> Result<CompiledRule, LoadError> {
        let detection: String = detection.lines().map(|l| format!("    {l}\n")).collect();
        let text = format!(
            "title: Test Rule\nid: test-1\nlevel: high\nlogsource:\n    category: webserver\ndetection:\n{detection}"
        );
        let origin = RuleOrigin::Analyst(PathBuf::from("my.yml"));
        match parse_documents(&text, origin, "my.yml").remove(0) {
            Ok(Parsed::Rule(rule)) => compile(rule),
            other => panic!("expected a rule, got {other:?}"),
        }
    }

    fn rule(detection: &str) -> CompiledRule {
        try_rule(detection).expect("compiles")
    }

    fn hit(selections: &[&str], decoded: bool) -> Option<Hit> {
        Some(Hit {
            selections: selections.iter().map(|s| (*s).to_string()).collect(),
            decoded,
        })
    }

    const SQLI: &str = "\
selection:
    cs-method: 'GET'
keywords:
    - 'UNION SELECT'
    - '@@version'
filter_main_status:
    sc-status: 404
condition: selection and keywords and not 1 of filter_main_*";

    #[test]
    fn sqli_rule_shape_matches() {
        let rule = rule(SQLI);
        assert_eq!(rule.meta.title, "Test Rule");
        assert_eq!(rule.origin.to_string(), "my.yml");
        let event = |method, status| {
            TestEvent::raw("GET /a.aspx id=1 union select 2 -")
                .with(FieldKey::CsMethod, method)
                .status(status)
        };
        assert_eq!(
            rule.evaluate(&event("GET", 200)),
            hit(&["selection:cs-method", "keywords"], false)
        );
        assert_eq!(rule.evaluate(&event("GET", 404)), None);
        assert_eq!(rule.evaluate(&event("POST", 200)), None);
    }

    #[test]
    fn decoded_payload_matches_and_is_marked() {
        let field =
            rule("selection:\n    cs-uri-query|contains: 'UNION SELECT'\ncondition: selection");
        assert_eq!(
            field.evaluate(&TestEvent::query("id=1%27%20UNION%20SELECT%201")),
            hit(&["selection:cs-uri-query"], true)
        );
        assert_eq!(
            field.evaluate(&TestEvent::query("id=1 UNION SELECT 1")),
            hit(&["selection:cs-uri-query"], false)
        );
        // A match as logged is not marked, whatever else is encoded.
        assert_eq!(
            field.evaluate(&TestEvent::query("UNION SELECT %31")),
            hit(&["selection:cs-uri-query"], false)
        );
        let keywords = rule("keywords:\n    - '../'\ncondition: keywords");
        assert_eq!(
            keywords.evaluate(&TestEvent::raw("GET /%2e%2e%2fx")),
            hit(&["keywords"], true)
        );
    }

    #[test]
    fn plus_is_a_space_only_where_it_is_logged_for_one() {
        for (field, key, matches) in [
            ("cs-uri-query", FieldKey::CsUriQuery, true),
            ("cs-uri", FieldKey::CsUri, true),
            ("cs-uri-stem", FieldKey::CsUriStem, false),
            ("cs-user-agent", FieldKey::CsUserAgent, true),
            ("cs-referer", FieldKey::CsReferer, true),
            ("cs-cookie", FieldKey::CsCookie, false),
        ] {
            let rule = rule(&format!(
                "selection:\n    {field}|contains: \"' or 1\"\ncondition: selection"
            ));
            let event = TestEvent::default().with(key.clone(), "%27+or+1");
            assert_eq!(rule.evaluate(&event).is_some(), matches, "{field}");
            // A `+` alone is enough to decode where it stands for a space.
            let event = TestEvent::default().with(key, "'+or+1");
            let label = format!("selection:{field}");
            let expected = matches.then(|| hit(&[&label], true)).flatten();
            assert_eq!(rule.evaluate(&event), expected, "{field}");
        }
        let union =
            rule("selection:\n    cs-uri-query|contains: 'UNION SELECT'\ncondition: selection");
        assert_eq!(
            union.evaluate(&TestEvent::query("id=1+UNION+SELECT")),
            hit(&["selection:cs-uri-query"], true)
        );
        let keywords = rule("keywords:\n    - \"' or 1\"\ncondition: keywords");
        assert_eq!(keywords.evaluate(&TestEvent::raw("'+or+1")), None);
        assert_eq!(keywords.evaluate(&TestEvent::raw("%27+or+1")), None);
        assert!(keywords.evaluate(&TestEvent::raw("%27%20or%201")).is_some());
    }

    #[test]
    fn user_agent_with_spaces_logged_as_plus_matches() {
        let rule = rule(
            "selection:\n    cs-user-agent|contains: 'Nmap Scripting Engine'\ncondition: selection",
        );
        let agent = |value| TestEvent::default().with(FieldKey::CsUserAgent, value);
        assert_eq!(
            rule.evaluate(&agent("Mozilla/5.0+(compatible;+Nmap+Scripting+Engine)")),
            hit(&["selection:cs-user-agent"], true)
        );
        // A rule written for the `+` form matches as logged.
        let plus = self::rule(
            "selection:\n    cs-user-agent|contains: 'Nmap+Scripting'\ncondition: selection",
        );
        assert_eq!(
            plus.evaluate(&agent("Nmap+Scripting+Engine")),
            hit(&["selection:cs-user-agent"], false)
        );
    }

    #[test]
    fn no_double_decoding() {
        let quote = rule("selection:\n    cs-uri-query|contains: \"'\"\ncondition: selection");
        assert_eq!(quote.evaluate(&TestEvent::query("a=%2527")), None);
        assert!(quote.evaluate(&TestEvent::query("a=%27")).is_some());
        let once = rule("selection:\n    cs-uri-query|contains: '=%27'\ncondition: selection");
        assert_eq!(
            once.evaluate(&TestEvent::query("a=%2527")),
            hit(&["selection:cs-uri-query"], true)
        );
    }

    #[test]
    fn a_filter_matching_as_logged_still_filters_the_decoded_line() {
        let rule = rule(
            "selection:\n    cs-uri-query|contains: 'a b'\nfilter:\n    cs-uri-query|contains: '%20'\ncondition: selection and not filter",
        );
        assert_eq!(rule.evaluate(&TestEvent::query("a%20b")), None);
        assert!(rule.evaluate(&TestEvent::query("a b")).is_some());
        // And one matching only when decoded filters too.
        let rule = self::rule(
            "selection:\n    cs-uri-query|contains: 'a b'\nfilter:\n    cs-uri-query|contains: '<ok>'\ncondition: selection and not filter",
        );
        assert_eq!(rule.evaluate(&TestEvent::query("a%20b%3Cok%3E")), None);
        assert!(rule.evaluate(&TestEvent::query("a%20b")).is_some());
    }

    #[test]
    fn misspelled_field_is_a_load_error_with_suggestion() {
        let err = try_rule("selection:\n    cs-user-agnet|contains: 'x'\ncondition: selection")
            .unwrap_err();
        assert_eq!(err.file, "my.yml");
        assert_eq!(err.rule.as_deref(), Some("Test Rule"));
        assert_eq!(
            err.message,
            "selection: unknown field 'cs-user-agnet' (did you mean 'cs-user-agent'?)"
        );
    }

    #[test]
    fn header_form_field_reads_extra() {
        let rule =
            rule("selection:\n    cs(X-Forwarded-For)|contains: '10.'\ncondition: selection");
        for name in ["cs(x-forwarded-for)", "x-forwarded-for"] {
            let key = FieldKey::Other(name.into());
            let event = TestEvent::default().with(key.clone(), "10.0.0.1");
            assert_eq!(
                rule.evaluate(&event),
                hit(&["selection:cs(X-Forwarded-For)"], false)
            );
            let event = TestEvent::default().with(key, "192.0.2.1");
            assert_eq!(rule.evaluate(&event), None);
        }
    }

    #[test]
    fn missing_field_does_not_match_and_does_not_panic() {
        let rule = rule("selection:\n    cs-user-agent|contains: 'x'\ncondition: selection");
        assert_eq!(rule.evaluate(&TestEvent::default()), None);
        let rule = self::rule(SQLI);
        assert_eq!(rule.evaluate(&TestEvent::default()), None);
    }

    #[test]
    fn evaluate_is_total_over_hostile_lines() {
        let rules = [
            rule(SQLI),
            rule("keywords:\n    - 'AAAA'\n    - '#If'\ncondition: keywords"),
            rule("s:\n    cs-uri-query|re: '(A+)+B$'\ncondition: s"),
            rule("s:\n    cs-uri-query: '*A*%*B?'\ncondition: not s"),
        ];
        let lines = [
            String::new(),
            "%".into(),
            "%4".into(),
            "%ZZ".into(),
            "%41".repeat((1 << 20) / 3),
            "\u{2028}#If".into(),
            String::from_utf8_lossy(&[0xff; 100]).into_owned(),
        ];
        for line in &lines {
            let event = TestEvent::raw(line)
                .with(FieldKey::CsMethod, "GET")
                .with(FieldKey::CsUriQuery, line);
            for rule in &rules {
                assert_eq!(rule.evaluate(&event), rule.evaluate(&event));
            }
        }
        let found = |line: &str| rules[1].evaluate(&TestEvent::raw(line));
        assert_eq!(found(&lines[4]), hit(&["keywords"], true));
        assert_eq!(found(&lines[5]), hit(&["keywords"], false));
        assert_eq!(found(&lines[3]), None);
    }

    #[test]
    fn a_map_needs_every_field_and_a_list_any_entry() {
        let rule = rule(
            "s:\n    - cs-method: PUT\n      cs-uri-query|contains: a\n    - cs-uri-query|endswith: b\n    - rawword\ncondition: s",
        );
        let event = |method, query| TestEvent::query(query).with(FieldKey::CsMethod, method);
        assert_eq!(
            rule.evaluate(&event("PUT", "xax")),
            hit(&["s:cs-method", "s:cs-uri-query"], false)
        );
        assert_eq!(rule.evaluate(&event("GET", "xax")), None);
        // A field two entries match on is named once.
        assert_eq!(
            rule.evaluate(&event("PUT", "ab")),
            hit(&["s:cs-method", "s:cs-uri-query"], false)
        );
        assert_eq!(
            rule.evaluate(&TestEvent::raw("x RAWWORD x")),
            hit(&["s"], false)
        );
    }

    #[test]
    fn several_conditions_are_alternatives() {
        let rule =
            rule("a:\n    sc-status: 500\nb:\n    cs-method: PUT\ncondition:\n    - a\n    - b");
        let put = TestEvent::default().with(FieldKey::CsMethod, "PUT");
        assert_eq!(rule.evaluate(&put), hit(&["b:cs-method"], false));
        assert_eq!(
            rule.evaluate(&put.status(500)),
            hit(&["a:sc-status", "b:cs-method"], false)
        );
        assert_eq!(rule.evaluate(&TestEvent::default().status(200)), None);
    }

    #[test]
    fn quantifiers_and_what_a_hit_names() {
        let base = "sel_a:\n    cs-uri-query|contains: a\nsel_b:\n    cs-uri-query|contains: b\n_c:\n    cs-uri-query|contains: c\ncondition: ";
        let check = |condition: &str, query: &str| {
            rule(&format!("{base}{condition}")).evaluate(&TestEvent::query(query))
        };
        let (a, b, c) = (
            "sel_a:cs-uri-query",
            "sel_b:cs-uri-query",
            "_c:cs-uri-query",
        );
        assert_eq!(check("1 of sel_*", "b"), hit(&[b], false));
        assert_eq!(check("all of sel_*", "ab"), hit(&[a, b], false));
        assert_eq!(check("all of sel_*", "a"), None);
        assert_eq!(check("1 of them", "c"), None);
        assert_eq!(check("all of them", "ab"), hit(&[a, b], false));
        // Only what made the condition true is named.
        assert_eq!(check("(sel_a and sel_b) or _c", "ac"), hit(&[c], false));
        assert_eq!(check("sel_a or not sel_b", "x"), hit(&[], false));
        assert_eq!(check("sel_a and sel_a", "a"), hit(&[a], false));
    }

    #[test]
    fn bad_detections_are_load_errors_naming_the_part() {
        for (detection, message) in [
            (
                "s:\n    cs-method|base64: x\ncondition: s",
                "s: cs-method: unsupported modifier `base64`",
            ),
            (
                "s:\n    cs-method: []\ncondition: s",
                "s: cs-method: the list of values is empty",
            ),
            (
                "s:\n    cs-method: {a: b}\ncondition: s",
                "s: cs-method: a value cannot be a mapping",
            ),
            ("s: []\ncondition: s", "s: search identifier is empty"),
            ("s: {}\ncondition: s", "s: search identifier is empty"),
            ("s: [{}]\ncondition: s", "s: search identifier is empty"),
            ("s:\ncondition: s", "s: search identifier is empty"),
            ("s:\n    - [a]\ncondition: s", "s: a value cannot be a list"),
            (
                "s:\n    7: x\ncondition: s",
                "s: field name is not a string",
            ),
            (
                "s:\n    '|all': [x]\ncondition: s",
                "s: `|all` has no field name",
            ),
            ("7: x\ncondition: s", "search identifier is not a string"),
            (
                "s: x\ntimeframe: 5m\ncondition: s",
                "timeframe is not supported",
            ),
            (
                "s: x\ncondition: nope",
                "condition: unknown identifier `nope`",
            ),
            (
                "s: x\ncondition: s | count() > 5",
                "condition: aggregation conditions are not supported",
            ),
            (
                "s: x\ncondition: [s, 'condition']",
                "condition: unknown identifier `condition`",
            ),
        ] {
            let err = try_rule(detection).unwrap_err();
            assert_eq!(err.message, message, "{detection}");
            assert_eq!(err.file, "my.yml");
            assert_eq!(err.rule.as_deref(), Some("Test Rule"));
        }
    }
}
