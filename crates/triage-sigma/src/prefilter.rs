//! Ruling out, with one pass over a line, the rules it cannot match.
//!
//! Nearly every request matches no rule, and testing each rule on its own
//! would lowercase and decode the same values again for every one.

use std::borrow::Cow;

use crate::value::fold;
use crate::{percent_decode, CompiledRule, Event};

/// Literals, lowercased and at least [`PIECE`] bytes long, of which one occurs
/// in the raw line, as logged or percent-decoded, of every event a rule
/// matches.
pub(crate) type Gate = Vec<String>;

/// Bytes of a literal that are looked for first.
pub(crate) const PIECE: usize = 3;

/// Bytes looked at together.
const BLOCK: usize = 64;

/// What most requests are made of. A piece that occurs here is found often and
/// for nothing, so of each literal another is taken if there is one.
const ORDINARY: &str = " - - GET POST HTTP/1.1 HTTP/2.0 http://www. https://www. .com/ .net/ .org/ \
    /index.html /default.aspx .asp .ashx .asmx .axd .svc .php .js .css .png .jpg .gif .svg .ico .woff2 .json .xml .exe \
    /api/ /images/ /scripts/ /content/ /assets/ /static/ /bundles/ /web/ ?id= &id= ?v= &page= name= type= date= user= \
    code= size= true false null ../ select order object service filter profile convert ns/ ers/ \
    Mozilla/5.0+(Windows+NT+10.0;+Win64;+x64)+AppleWebKit/537.36+(KHTML,+like+Gecko)+Chrome/120.0.0.0+Safari/537.36+Edg/ \
    (Macintosh;+Intel+Mac+OS+X+10_15_7) (iPhone;+CPU+iPhone+OS+17_0+like+Mac+OS+X) Version/ Mobile/ Android Linux \
    Firefox/ rv: Gecko/ (compatible; bot/ .NET+CLR Trident/ MSIE ASP.NET_SessionId=";

/// How unlikely a literal is to occur by chance: its length, with everything
/// but letters and digits counted twice. That is enough to prefer an attack
/// string over a method or status.
pub(crate) fn rarity(literal: &[u8]) -> usize {
    literal
        .iter()
        .map(|b| if b.is_ascii_alphanumeric() { 1 } else { 2 })
        .sum()
}

/// A byte as it is compared: without the bit that tells letter case and the
/// one only non-ASCII bytes have, so that a set of pieces fits in 32 KB. `+`
/// is the space it may stand for, which spares decoding most user agents.
fn six_bits(b: u8) -> u8 {
    let b = if b == b'+' { b' ' } else { b };
    (b & 0x1f) | ((b & 0x40) >> 1)
}

/// A piece as six-bit bytes: the first two as one number, and the third.
type Piece = (u16, u8);

fn pair(a: u8, b: u8) -> u16 {
    u16::from(a) << 6 | u16::from(b)
}

/// The pieces of a text given as six-bit bytes, in order.
fn pieces(six: &[u8]) -> impl Iterator<Item = Piece> + use<'_> {
    six.windows(PIECE)
        .map(|piece| (pair(piece[0], piece[1]), piece[2]))
}

/// A set of pieces: a word for each pair of first bytes, with a bit for each
/// third byte.
#[derive(Debug, Clone)]
struct PieceSet(Box<[u64; PieceSet::PAIRS]>);

impl Default for PieceSet {
    fn default() -> Self {
        PieceSet(Box::new([0; Self::PAIRS]))
    }
}

impl PieceSet {
    const PAIRS: usize = 1 << 12;

    fn insert(&mut self, (pair, third): Piece) {
        self.0[usize::from(pair) % Self::PAIRS] |= 1 << (third % 64);
    }

    /// 1 when the piece is in the set, or else 0.
    fn has(&self, (pair, third): Piece) -> u64 {
        (self.0[usize::from(pair) % Self::PAIRS] >> (third % 64)) & 1
    }
}

/// The rules found so far for a line, a bit for each: however often a line
/// repeats a literal, this holds no more than there are rules. Most lines have
/// none, and for those it stays empty and allocates nothing.
#[derive(Default)]
struct Found(Vec<u64>);

impl Found {
    fn has(&self, rule: usize) -> bool {
        self.0
            .get(rule / 64)
            .is_some_and(|word| word >> (rule % 64) & 1 == 1)
    }

    fn insert(&mut self, rule: usize) {
        if self.0.len() <= rule / 64 {
            self.0.resize(rule / 64 + 1, 0);
        }
        self.0[rule / 64] |= 1 << (rule % 64);
    }

    /// Ascending.
    fn into_indexes(self) -> Vec<usize> {
        let count = self.0.iter().map(|word| word.count_ones() as usize).sum();
        let mut indexes = Vec::with_capacity(count);
        for (at, mut word) in self.0.into_iter().enumerate() {
            while word != 0 {
                indexes.push(at * 64 + word.trailing_zeros() as usize);
                word &= word - 1;
            }
        }
        indexes
    }
}

/// A literal to find by one of its pieces.
#[derive(Debug, Clone)]
struct Literal {
    piece: Piece,
    /// Where in the literal the piece is.
    offset: usize,
    six: Vec<u8>,
    rule: usize,
}

/// Finds the rules of a set that an event might match.
#[derive(Debug, Clone)]
pub(crate) struct Prefilter {
    pieces: PieceSet,
    /// By `piece`.
    literals: Vec<Literal>,
    /// Rules nothing can be told about without evaluating them.
    always: Vec<usize>,
    rules: usize,
}

impl Prefilter {
    pub(crate) fn new(rules: &[CompiledRule]) -> Self {
        let mut ordinary = PieceSet::default();
        let six: Vec<u8> = ORDINARY.bytes().map(six_bits).collect();
        for piece in pieces(&six) {
            ordinary.insert(piece);
        }
        let mut set = PieceSet::default();
        let mut literals = Vec::new();
        let mut always = Vec::new();
        for (rule, compiled) in rules.iter().enumerate() {
            let found: Option<Vec<Literal>> = compiled.gate().and_then(|gate| {
                gate.iter()
                    .map(|text| Literal::new(text, rule, &ordinary))
                    .collect()
            });
            match found {
                Some(found) => literals.extend(found),
                None => always.push(rule),
            }
        }
        for literal in &literals {
            set.insert(literal.piece);
        }
        literals.sort_by_key(|literal| literal.piece);
        Prefilter {
            pieces: set,
            literals,
            always,
            rules: rules.len(),
        }
    }

    /// Indexes of the rules to evaluate, ascending. A rule left out does not
    /// match the event.
    pub(crate) fn candidates(&self, event: &dyn Event) -> Vec<usize> {
        if !event.values_in_raw_line() {
            return (0..self.rules).collect();
        }
        let line = event.raw_line();
        let mut found = Found::default();
        for rule in &self.always {
            found.insert(*rule);
        }
        self.search(line, &mut found);
        if let Some(decoded) = percent_decode(line, false) {
            self.search(&decoded, &mut found);
        }
        found.into_indexes()
    }

    /// Adds the rules that have a literal in the text.
    fn search(&self, text: &str, found: &mut Found) {
        // Only ASCII letters compare equal in either case. Other text is
        // lowercased, which can also turn a letter into an ASCII one.
        let text = if text.is_ascii() {
            Cow::Borrowed(text)
        } else {
            fold(text)
        };
        let bytes = text.as_bytes();
        for start in (0..bytes.len()).step_by(BLOCK) {
            // With the first bytes of the next block, for the pieces that lie
            // across the two. Every step works on whole arrays, which the
            // compiler turns into vector instructions; past the end of the text
            // they hold zeros, and `check` finds no literal there.
            let mut six = [0; BLOCK + PIECE - 1];
            let end = bytes.len().min(start + six.len());
            six[..end - start].copy_from_slice(&bytes[start..end]);
            for b in &mut six {
                *b = six_bits(*b);
            }
            let mut pairs = [0; BLOCK];
            for (i, number) in pairs.iter_mut().enumerate() {
                *number = pair(six[i], six[i + 1]);
            }
            // One bit for each place in the block a piece of the set is at.
            let mut at = 0;
            for i in 0..BLOCK {
                at |= self.pieces.has((pairs[i], six[i + 2])) << i;
            }
            while at != 0 {
                let i = at.trailing_zeros() as usize;
                at &= at - 1;
                self.check(bytes, start + i, (pairs[i], six[i + 2]), found);
            }
        }
    }

    /// Adds the rules of the literals around the piece found at `at`.
    fn check(&self, bytes: &[u8], at: usize, piece: Piece, found: &mut Found) {
        let first = self.literals.partition_point(|l| l.piece < piece);
        for literal in self.literals[first..]
            .iter()
            .take_while(|l| l.piece == piece)
        {
            if found.has(literal.rule) {
                continue;
            }
            let text = at
                .checked_sub(literal.offset)
                .and_then(|start| bytes.get(start..start + literal.six.len()));
            if text.is_some_and(|text| {
                text.iter()
                    .map(|b| six_bits(*b))
                    .eq(literal.six.iter().copied())
            }) {
                found.insert(literal.rule);
            }
        }
    }
}

impl Literal {
    /// `None` when the text is too short to have a piece.
    fn new(text: &str, rule: usize, ordinary: &PieceSet) -> Option<Self> {
        let six: Vec<u8> = text.bytes().map(six_bits).collect();
        let (offset, piece) = pieces(&six).enumerate().max_by_key(|(offset, piece)| {
            let bytes = &text.as_bytes()[*offset..*offset + PIECE];
            let common = bytes.contains(&b'%') || ordinary.has(*piece) == 1;
            (!common, rarity(bytes))
        })?;
        Some(Literal {
            piece,
            offset,
            six,
            rule,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::{
        compile, load, parse_documents, resolve_field, Parsed, RuleOrigin, RuleSetOptions,
    };
    use crate::{FieldKey, FieldValue};

    #[derive(Default)]
    struct Line {
        fields: HashMap<FieldKey, String>,
        status: Option<i64>,
        raw: String,
        in_line: bool,
    }

    impl Event for Line {
        fn field(&self, key: &FieldKey) -> Option<FieldValue<'_>> {
            match (key, self.status) {
                (FieldKey::ScStatus, Some(status)) => Some(FieldValue::Int(status)),
                _ => self.fields.get(key).map(|v| FieldValue::Str(v)),
            }
        }

        fn raw_line(&self) -> &str {
            &self.raw
        }

        fn values_in_raw_line(&self) -> bool {
            self.in_line
        }
    }

    fn line(fields: &[(&str, &str)], status: Option<i64>) -> Line {
        let mut values: Vec<String> = fields
            .iter()
            // Not logged: joined from stem and query.
            .filter(|(name, _)| *name != "cs-uri")
            .map(|(_, v)| v.to_string())
            .collect();
        values.extend(status.map(|s| s.to_string()));
        Line {
            fields: fields
                .iter()
                .map(|(name, v)| (resolve_field(name).unwrap(), v.to_string()))
                .collect(),
            status,
            raw: values.join(" "),
            in_line: true,
        }
    }

    fn rule(detection: &str) -> CompiledRule {
        let text = format!(
            "title: t\nid: 6d1c0b1e-0000-4000-8000-000000000001\nlevel: low\nlogsource:\n    category: webserver\ndetection:\n{detection}\n"
        );
        let mut parsed = parse_documents(&text, RuleOrigin::Analyst("t.yml".into()), "t.yml");
        match parsed.remove(0) {
            Ok(Parsed::Rule(rule)) => compile(rule).unwrap(),
            other => panic!("{other:?}"),
        }
    }

    fn literals(detection: &str) -> Option<Gate> {
        rule(detection).gate()
    }

    #[test]
    fn a_literal_is_found_wherever_it_is() {
        let rules = [
            rule("    sel:\n        cs-uri-query|contains: '=<script>'\n    condition: sel"),
            rule("    sel:\n        cs-uri-query|contains: \"\\u2028\"\n    condition: sel"),
            rule("    sel:\n        cs-user-agent|contains: 'bad bot'\n    condition: sel"),
        ];
        let prefilter = Prefilter::new(&rules);
        let search = |text: &str| {
            let mut found = Found::default();
            prefilter.search(text, &mut found);
            found.into_indexes()
        };
        for (index, text) in [
            (0, "=<SCRIPT>"),
            (1, "\u{2028}"),
            (2, "BAD+bot"),
            (2, "bad bot"),
        ] {
            // Up to, over and after the ends of blocks.
            for before in 0..2 * BLOCK + 3 {
                let text = format!("{}{text}", "-".repeat(before));
                assert_eq!(search(&text), [index], "{text}");
                assert_eq!(search(&format!("{text}--")), [index], "{text}");
            }
        }
        for text in ["", "=", "=<", "=<script", "<script>", "bad", "/a?page=2"] {
            assert!(search(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn a_joined_uri_is_not_searched_for_across_the_question_mark() {
        let gate =
            literals("    sel:\n        cs-uri|contains: 'page.aspx?x=1'\n    condition: sel");
        assert_eq!(gate.unwrap(), ["page.aspx"]);
        assert_eq!(
            literals("    sel:\n        cs-uri|contains: 'a?bc'\n    condition: sel"),
            None
        );
    }

    #[test]
    fn an_event_whose_values_may_not_be_in_the_line_gets_every_rule() {
        let rules = load(&RuleSetOptions::default()).unwrap().rules().to_vec();
        let mut event = line(&[("cs-method", "GET")], None);
        assert!(Prefilter::new(&rules).candidates(&event).is_empty());
        event.in_line = false;
        assert_eq!(
            Prefilter::new(&rules).candidates(&event),
            (0..rules.len()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn every_builtin_rule_has_a_gate() {
        let set = load(&RuleSetOptions::default()).unwrap();
        let ungated: Vec<_> = set
            .rules()
            .iter()
            .filter(|rule| rule.gate().is_none())
            .map(|rule| &rule.meta.title)
            .collect();
        assert!(ungated.is_empty(), "evaluated for every line: {ungated:?}");
    }

    #[test]
    fn the_rarest_required_literals_are_the_gate() {
        let gate = literals(
            "    sel:\n        cs-method: GET\n        cs-uri-query|contains: ['={{', '=${']\n    condition: sel",
        );
        assert_eq!(gate.unwrap(), ["={{", "=${"]);
        let all = literals(
            "    sel:\n        cs-uri-query|contains|all: [a, LONGER]\n    condition: sel",
        );
        assert_eq!(all.unwrap(), ["longer"]);
        let wildcard = literals("    sel:\n        cs-uri-query: 'ab*cde?f'\n    condition: sel");
        assert_eq!(wildcard.unwrap(), ["cde"]);
    }

    #[test]
    fn a_rule_that_can_match_without_a_literal_has_no_gate() {
        for detection in [
            "    sel:\n        cs-uri-query|contains: xyz\n    condition: not sel",
            "    sel:\n        cs-uri-query|contains: xy\n    condition: sel",
            "    sel:\n        cs-uri-query|contains: xyz\n    other:\n        cs-referer: null\n    condition: sel or other",
            "    sel:\n        cs-uri-query: [xyz, null]\n    condition: sel",
            "    sel:\n        cs-uri-query|re: 'x+'\n    condition: sel",
            "    sel:\n        cs-uri-query: '*'\n    condition: sel",
            "    sel:\n        cs-uri-query: ''\n    condition: sel",
        ] {
            assert_eq!(literals(detection), None, "{detection}");
        }
    }

    /// The prefilter may only leave out rules that do not match.
    #[test]
    fn no_matching_rule_is_left_out() {
        let mut rules = load(&RuleSetOptions::default()).unwrap().rules().to_vec();
        rules.extend(
            [
                "    sel:\n        cs-uri-query|contains|cased: 'ÉCOLE'\n    condition: sel",
                "    sel:\n        cs-uri-query|contains: 'École'\n    condition: sel",
                "    sel:\n        cs-uri-query|contains: 'kelvin'\n    condition: sel",
                "    sel:\n        cs-uri-query|contains|all: [one, two, '']\n    condition: sel",
                "    sel:\n        cs-uri-query: 'st?rt*END'\n    condition: sel",
                "    sel:\n        cs-uri-query|re: 'q=\\d+$'\n    condition: sel",
                "    sel:\n        sc-status: 418\n    condition: sel",
                "    sel:\n        sc-status|startswith: 41\n    condition: sel",
                "    sel:\n        cs-user-agent|contains: 'bad bot'\n    condition: sel",
                "    kw: ['two words']\n    ok:\n        sc-status: 200\n    condition: kw and not ok",
                "    ok:\n        sc-status: 200\n    condition: not ok",
            ]
            .map(rule),
        );
        let prefilter = Prefilter::new(&rules);
        let queries = [
            "",
            "ÉCOLE",
            "%C3%89COLE",
            "école",
            "\u{212A}elvin",
            "%E2%84%AAELVIN",
            "two+one",
            "startxend",
            "START%20eNd",
            "q=12",
            "two%20words",
            "id=1+UNION+SELECT+1",
            "id=1%20union%20select%201",
            "a=${jndi:ldap://x}",
            "%24%7Bjndi:x%7D",
            "@x.y/mapi/nspi",
            "@@version&cmd=whoami",
            "x=cmd+/c+dir",
            "=<script>&f=../../../etc/passwd",
            "=%3Cscript%3E&f=%2e%2e/%2e%2e/%2e%2e/etc/",
            "a\u{2028}#If\u{201C}",
            "__VIEWSTATE=T2JqZWN0RGF0YVByb3ZpZGVy",
            "~1a.aspx",
            "%",
            "%4",
            "DisplayMode=Edit",
        ];
        let stems = [
            "/",
            "/web.config",
            "/%2eenv",
            "/.git/config",
            "/x/%2e%2e/%2e%2e/y",
            "/shell.aspx",
            "/aspnet_client/a.aspx",
            "/autodiscover/autodiscover.json",
            "/_layouts/15/ToolPane.aspx",
            "/ecp/default.js",
            "/a*~1",
            "/mgmt/tm/util/bash",
        ];
        let mut matched = vec![0; rules.len()];
        for query in queries {
            for stem in stems {
                for method in ["GET", "POST"] {
                    for status in [None, Some(200), Some(404), Some(418)] {
                        for agent in ["Mozilla/5.0+(X)", "bad+bot", "Nmap+Scripting+Engine"] {
                            let uri = format!("{stem}?{query}");
                            let event = line(
                                &[
                                    ("cs-method", method),
                                    ("cs-uri-stem", stem),
                                    ("cs-uri-query", query),
                                    ("cs-uri", &uri),
                                    ("cs-user-agent", agent),
                                ],
                                status,
                            );
                            let candidates = prefilter.candidates(&event);
                            assert!(candidates.is_sorted_by(|a, b| a < b));
                            for (index, rule) in rules.iter().enumerate() {
                                if rule.evaluate(&event).is_some() {
                                    matched[index] += 1;
                                    assert!(
                                        candidates.contains(&index),
                                        "{} left out for {uri}",
                                        rule.meta.title
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }
        // The added rules all match something, so the check means something.
        let builtin = rules.len() - 11;
        assert!(matched[builtin..].iter().all(|n| *n > 0), "{matched:?}");
        assert!(matched[..builtin].iter().filter(|n| **n > 0).count() > 15);
    }

    /// A literal found at every byte of a long line names its rule once.
    #[test]
    fn candidates_take_no_more_room_than_there_are_rules() {
        let rules: Vec<CompiledRule> = (0..10)
            .map(|_| rule("    sel:\n        cs-uri-query|contains: '%%%'\n    condition: sel"))
            .collect();
        let query = "%".repeat(1 << 20);
        let event = line(&[("cs-uri-query", &query)], None);
        let candidates = Prefilter::new(&rules).candidates(&event);
        assert_eq!(candidates, (0..rules.len()).collect::<Vec<_>>());
        assert!(
            candidates.capacity() <= rules.len(),
            "room for {}",
            candidates.capacity()
        );
    }

    #[test]
    fn an_ordinary_request_has_no_candidates() {
        let set = load(&RuleSetOptions::default()).unwrap();
        let event = line(
            &[
                ("cs-method", "GET"),
                ("cs-uri-stem", "/shop/list.aspx"),
                ("cs-uri-query", "page=2&sort=name"),
                ("cs-user-agent", "Mozilla/5.0+(Windows+NT+10.0)"),
            ],
            Some(200),
        );
        assert!(Prefilter::new(set.rules()).candidates(&event).is_empty());
    }
}
