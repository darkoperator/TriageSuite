//! Parsing a rule's `condition` into an expression over its search identifiers.

/// A parsed condition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    Ident(String),
    Not(Box<Expr>),
    And(Vec<Expr>),
    Or(Vec<Expr>),
    OneOf(Pattern),
    AllOf(Pattern),
}

/// What `1 of` and `all of` range over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pattern {
    /// Every identifier not starting with `_`.
    Them,
    /// An identifier in which `*` stands for any run of characters.
    Glob(String),
}

impl Pattern {
    /// Whether `name` is one of the identifiers this pattern ranges over.
    pub fn matches(&self, name: &str) -> bool {
        match self {
            Pattern::Them => !name.starts_with('_'),
            Pattern::Glob(glob) => glob_matches(glob, name),
        }
    }
}

/// `*` matches any run of characters; everything else matches itself.
/// Backtracks to the last `*` only, so it cannot blow up or recurse.
fn glob_matches(glob: &str, name: &str) -> bool {
    let (glob, name) = (glob.as_bytes(), name.as_bytes());
    let (mut g, mut n) = (0, 0);
    let mut star = None;
    while n < name.len() {
        if glob.get(g) == Some(&b'*') {
            g += 1;
            star = Some((g, n));
        } else if glob.get(g) == Some(&name[n]) {
            g += 1;
            n += 1;
        } else if let Some((after, from)) = star {
            g = after;
            n = from + 1;
            star = Some((after, n));
        } else {
            return false;
        }
    }
    glob[g..].iter().all(|&b| b == b'*')
}

/// Parentheses and `not` may nest this far; deeper would risk the stack.
const MAX_DEPTH: usize = 64;

/// Parses one condition. `names` are the rule's search identifiers.
///
/// `not` binds tighter than `and`, which binds tighter than `or`. Keywords are
/// case-insensitive, identifiers are not. A rule listing several conditions
/// matches when any does: parse each and combine them with [`Expr::Or`].
pub fn parse_condition(text: &str, names: &[String]) -> Result<Expr, String> {
    if text.contains('|') {
        return Err("aggregation conditions are not supported".into());
    }
    let mut parser = Parser {
        tokens: tokenize(text),
        next: 0,
        names,
    };
    let expr = parser.or(0)?;
    match parser.peek() {
        None => Ok(expr),
        Some(extra) => Err(format!("unexpected `{extra}` in condition")),
    }
}

/// Splits into parentheses and words.
fn tokenize(text: &str) -> Vec<&str> {
    let mut tokens = Vec::new();
    for chunk in text.split_whitespace() {
        let mut start = 0;
        for (at, paren) in chunk.match_indices(['(', ')']) {
            if at > start {
                tokens.push(&chunk[start..at]);
            }
            tokens.push(paren);
            start = at + paren.len();
        }
        if start < chunk.len() {
            tokens.push(&chunk[start..]);
        }
    }
    tokens
}

fn is_keyword(word: &str) -> bool {
    ["and", "or", "not", "of", "them"]
        .iter()
        .any(|keyword| word.eq_ignore_ascii_case(keyword))
}

struct Parser<'a> {
    tokens: Vec<&'a str>,
    next: usize,
    names: &'a [String],
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a str> {
        self.tokens.get(self.next).copied()
    }

    fn take(&mut self) -> Option<&'a str> {
        let token = self.peek()?;
        self.next += 1;
        Some(token)
    }

    fn eat(&mut self, keyword: &str) -> bool {
        let found = self.peek().is_some_and(|t| t.eq_ignore_ascii_case(keyword));
        if found {
            self.next += 1;
        }
        found
    }

    fn or(&mut self, depth: usize) -> Result<Expr, String> {
        let mut terms = vec![self.and(depth)?];
        while self.eat("or") {
            terms.push(self.and(depth)?);
        }
        Ok(join_terms(terms, Expr::Or))
    }

    fn and(&mut self, depth: usize) -> Result<Expr, String> {
        let mut terms = vec![self.unary(depth)?];
        while self.eat("and") {
            terms.push(self.unary(depth)?);
        }
        Ok(join_terms(terms, Expr::And))
    }

    fn unary(&mut self, depth: usize) -> Result<Expr, String> {
        let Some(token) = self.take() else {
            return Err("condition ends too soon".into());
        };
        if token.eq_ignore_ascii_case("not") {
            let inner = self.unary(deeper(depth)?)?;
            return Ok(Expr::Not(Box::new(inner)));
        }
        if token == "(" {
            let inner = self.or(deeper(depth)?)?;
            return match self.take() {
                Some(")") => Ok(inner),
                _ => Err("missing `)` in condition".into()),
            };
        }
        if token == ")" || is_keyword(token) {
            return Err(format!("unexpected `{token}` in condition"));
        }
        // `1` and `all` are quantifiers only when `of` follows.
        if self.eat("of") {
            return self.quantified(token);
        }
        if self.names.iter().any(|name| name == token) {
            Ok(Expr::Ident(token.to_string()))
        } else {
            Err(format!("unknown identifier `{token}`"))
        }
    }

    /// The rest of `<quantifier> of <pattern>`.
    fn quantified(&mut self, quantifier: &str) -> Result<Expr, String> {
        let wrap = if quantifier == "1" {
            Expr::OneOf
        } else if quantifier.eq_ignore_ascii_case("all") {
            Expr::AllOf
        } else {
            return Err(format!(
                "`{quantifier} of` is not supported, only `1 of` and `all of`"
            ));
        };
        let Some(word) = self.take() else {
            return Err("condition ends too soon".into());
        };
        let pattern = if word.eq_ignore_ascii_case("them") {
            Pattern::Them
        } else if word == "(" || word == ")" || is_keyword(word) {
            return Err(format!("unexpected `{word}` in condition"));
        } else {
            Pattern::Glob(word.to_string())
        };
        if !self.names.iter().any(|name| pattern.matches(name)) {
            return Err(format!("`{word}` matches no identifier"));
        }
        Ok(wrap(pattern))
    }
}

fn deeper(depth: usize) -> Result<usize, String> {
    if depth < MAX_DEPTH {
        Ok(depth + 1)
    } else {
        Err(format!(
            "condition is nested more than {MAX_DEPTH} levels deep"
        ))
    }
}

/// A lone term stands for itself rather than a list of one.
fn join_terms(mut terms: Vec<Expr>, join: fn(Vec<Expr>) -> Expr) -> Expr {
    match terms.pop() {
        Some(only) if terms.is_empty() => only,
        last => {
            terms.extend(last);
            join(terms)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<Expr, String> {
        let names = ["a", "b", "c", "sel_one", "sel_two", "filter", "all", "1"].map(String::from);
        parse_condition(text, &names)
    }

    fn ident(name: &str) -> Expr {
        Expr::Ident(name.into())
    }

    fn not(inner: Expr) -> Expr {
        Expr::Not(Box::new(inner))
    }

    fn glob(pattern: &str) -> Pattern {
        Pattern::Glob(pattern.into())
    }

    fn error(text: &str) -> String {
        parse(text).expect_err(text)
    }

    #[test]
    fn precedence() {
        let expected = Expr::Or(vec![
            ident("a"),
            Expr::And(vec![ident("b"), not(ident("c"))]),
        ]);
        assert_eq!(parse("a or b and not c"), Ok(expected.clone()));
        assert_eq!(parse("a OR b And NOT c"), Ok(expected));
        assert_eq!(
            parse("a and b and c"),
            Ok(Expr::And(vec![ident("a"), ident("b"), ident("c")]))
        );
        assert_eq!(parse("not not a"), Ok(not(not(ident("a")))));
    }

    #[test]
    fn parens() {
        assert_eq!(
            parse("(a or b) and not(c)"),
            Ok(Expr::And(vec![
                Expr::Or(vec![ident("a"), ident("b")]),
                not(ident("c")),
            ]))
        );
        assert_eq!(parse("((a))"), Ok(ident("a")));
    }

    #[test]
    fn one_of_glob_and_them() {
        assert_eq!(parse("1 of sel_*"), Ok(Expr::OneOf(glob("sel_*"))));
        assert_eq!(parse("1 OF Them"), Ok(Expr::OneOf(Pattern::Them)));
        assert_eq!(
            parse("1 of sel* and not filter"),
            Ok(Expr::And(vec![
                Expr::OneOf(glob("sel*")),
                not(ident("filter")),
            ]))
        );
    }

    #[test]
    fn all_of_glob() {
        assert_eq!(parse("all of sel_*"), Ok(Expr::AllOf(glob("sel_*"))));
        assert_eq!(parse("ALL of them"), Ok(Expr::AllOf(Pattern::Them)));
        assert_eq!(parse("all of filter"), Ok(Expr::AllOf(glob("filter"))));
    }

    #[test]
    fn quantifier_words_alone_are_identifiers() {
        assert_eq!(
            parse("all or 1"),
            Ok(Expr::Or(vec![ident("all"), ident("1")]))
        );
    }

    #[test]
    fn unknown_identifier_is_an_error() {
        assert_eq!(error("a and nope"), "unknown identifier `nope`");
        assert_eq!(error("A"), "unknown identifier `A`");
        assert_eq!(error("sel_*"), "unknown identifier `sel_*`");
    }

    #[test]
    fn glob_matching_nothing_is_an_error() {
        assert_eq!(error("1 of nope*"), "`nope*` matches no identifier");
        assert_eq!(error("all of nope"), "`nope` matches no identifier");
        assert_eq!(
            parse_condition("1 of them", &[]),
            Err("`them` matches no identifier".into())
        );
    }

    #[test]
    fn them_leaves_out_underscore_names() {
        assert!(!Pattern::Them.matches("_helper"));
        assert!(Pattern::Them.matches("sel_one"));

        let hidden = ["_a", "_b"].map(String::from);
        for text in ["1 of them", "all of them"] {
            assert_eq!(
                parse_condition(text, &hidden),
                Err("`them` matches no identifier".into()),
                "{text}"
            );
        }
        // Still reachable by name and by glob.
        assert_eq!(parse_condition("_a", &hidden), Ok(ident("_a")));
        assert_eq!(
            parse_condition("1 of _*", &hidden),
            Ok(Expr::OneOf(glob("_*")))
        );
        assert_eq!(
            parse_condition("all of *", &hidden),
            Ok(Expr::AllOf(glob("*")))
        );
    }

    #[test]
    fn glob_wildcards() {
        let matches = |pattern: &str, name: &str| glob(pattern).matches(name);
        assert!(matches("*", ""));
        assert!(matches("sel*", "sel"));
        assert!(matches("*_one", "sel_one"));
        assert!(matches("s*_*e", "sel_one"));
        assert!(matches("a*ab", "aaab"));
        assert!(!matches("sel*", "Selection"));
        assert!(!matches("a*b", "abc"));
        assert!(!matches("sel", "sel_one"));
        assert!(Pattern::Them.matches("anything"));
    }

    #[test]
    fn aggregation_is_an_error() {
        for text in [
            "a | count() > 5",
            "a|count() by c-ip > 5",
            "a | near b",
            "|",
        ] {
            assert_eq!(error(text), "aggregation conditions are not supported");
        }
    }

    #[test]
    fn malformed_conditions_are_errors() {
        for text in [
            "",
            "   ",
            "a b",
            "a and",
            "or a",
            "not",
            "()",
            "(a",
            "a)",
            "them",
            "a of b",
            "2 of them",
            "1 of",
            "1 of (a)",
            "all of and",
            "a and or b",
        ] {
            assert!(!error(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn deep_nesting_is_an_error_not_a_stack_overflow() {
        let parens = |n: usize| format!("{}a{}", "(".repeat(n), ")".repeat(n));
        let nots = |n: usize| format!("{}a", "not ".repeat(n));
        let too_deep = "condition is nested more than 64 levels deep";
        assert_eq!(error(&parens(10_000)), too_deep);
        assert_eq!(error(&nots(10_000)), too_deep);
        assert_eq!(parse(&parens(64)), Ok(ident("a")));
        assert!(parse(&nots(64)).is_ok());
        assert_eq!(error(&parens(65)), too_deep);
        assert_eq!(error(&nots(65)), too_deep);
        // Depth is nesting, not the number of groups.
        assert!(parse(&vec!["(a)"; 200].join(" or ")).is_ok());
    }
}
