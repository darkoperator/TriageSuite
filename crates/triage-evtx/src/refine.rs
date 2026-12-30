//! `Refine` patterns, and what applying maps to a file's records may cost.

use std::sync::OnceLock;

use fancy_regex::{Match, Regex, RegexBuilder};

/// What the maps may still cost for one file, in the unit of
/// [`evtx::Budget`]. A map can take far longer over a value than reading it
/// did, so this is apart from the budget for reading: when it runs out, values
/// are left as they are logged, and no record is lost.
#[derive(Debug)]
pub struct MapWork {
    left: u64,
    /// Once a cost did not fit, nothing more is spent, so that the values
    /// after that point are all as logged and not some of them.
    ended: bool,
    incomplete: bool,
}

impl MapWork {
    pub fn new(limit: u64) -> Self {
        Self {
            left: limit,
            ended: false,
            incomplete: false,
        }
    }

    /// Whether any value was left as it was logged.
    pub fn incomplete(&self) -> bool {
        self.incomplete
    }

    /// For a value that costs too much by itself.
    pub(crate) fn leave_out(&mut self) {
        self.incomplete = true;
    }

    /// False when `cost` is more than is left, now or before.
    pub(crate) fn charge(&mut self, cost: usize) -> bool {
        match self.left.checked_sub(cost as u64) {
            Some(left) if !self.ended => self.left = left,
            _ => {
                self.ended = true;
                self.incomplete = true;
            }
        }
        !self.ended
    }
}

/// How often a search may backtrack before it is started again with the next
/// limit. A pattern without look-around never does, whatever the text. The
/// last is `fancy_regex`'s own, which decides what a pattern can find.
const LIMITS: [usize; 28] = [
    0, 15, 60, 250, 350, 500, 700, 1_000, 1_400, 2_000, 2_800, 4_000, 5_600, 8_000, 11_000, 16_000,
    22_000, 32_000, 45_000, 64_000, 90_000, 128_000, 180_000, 256_000, 360_000, 512_000, 720_000,
    1_000_000,
];
/// The limits tried before one that allows some steps for each byte of the
/// rest.
const LOW_LIMITS: usize = 3;
/// The charge for backtracking once; for a byte that is matched or searched,
/// without backtracking and with; and for a search beside those.
const BACKTRACK_COST: usize = 36;
const PLAIN_BYTE_COST: usize = 8;
const BYTE_COST: usize = 36;
const SEARCH_COST: usize = 256;

/// A `Refine` pattern. `fancy_regex` does not say how often a search
/// backtracked, only that it passed its limit: so a search starts under a low
/// one, and is charged at most a few times what it needed.
#[derive(Debug)]
pub(crate) struct Refine {
    pattern: String,
    /// The pattern under each of `LIMITS`, compiled when first needed.
    regexes: [OnceLock<Option<Regex>>; LIMITS.len()],
    label: Option<Label>,
}

/// The text every match starts with, or follows. Looking for it is far faster
/// than the pattern trying each place.
#[derive(Debug)]
struct Label {
    regex: Regex,
    /// When matches follow it: its length in characters.
    before: Option<usize>,
}

impl Label {
    /// For a pattern that is `(?<=text)` or `text` and then something, as most
    /// of the bundled ones are. One without look-around or `\b` is as fast
    /// without this.
    fn of(pattern: &str) -> Option<Self> {
        const SPECIAL: &[char] = &[
            '\\', '^', '$', '.', '|', '?', '*', '+', '(', ')', '[', ']', '{', '}',
        ];
        const REPEATS: [char; 4] = ['?', '*', '+', '{'];
        let slow = ["(?=", "(?!", "(?<", r"\b"];
        if pattern.contains('|') || !slow.iter().any(|part| pattern.contains(part)) {
            return None;
        }
        let (text, rest, follows) = match pattern.strip_prefix("(?<=") {
            Some(from) => {
                let (text, rest) = from.split_once(')')?;
                (text, rest, true)
            }
            None => {
                let (text, rest) = pattern.split_at(pattern.find(SPECIAL)?);
                (text, rest, false)
            }
        };
        if text.is_empty() || text.contains(SPECIAL) || rest.starts_with(REPEATS) {
            return None;
        }
        Some(Self {
            regex: Regex::new(&format!("(?i){text}")).ok()?,
            before: follows.then(|| text.chars().count()),
        })
    }
}

impl Refine {
    /// The pattern as EvtxECmd compiles it (`RegexOptions.IgnoreCase`);
    /// `None` when it does not compile, as .NET would refuse it.
    pub(crate) fn new(pattern: &str) -> Option<Self> {
        // By itself first: a stray bracket could match one added below.
        Regex::new(&format!("(?i){pattern}")).ok()?;
        let label = Label::of(pattern);
        let refine = Self {
            // After a label only one place is tried: when the pattern does not
            // match there, the last group does, and ends the search.
            pattern: match label {
                Some(_) => format!(r"(?i)(?:{pattern})|\G()"),
                None => format!("(?i){pattern}"),
            },
            regexes: Default::default(),
            label,
        };
        refine.regex(0).is_some().then_some(refine)
    }

    fn regex(&self, limit: usize) -> Option<&Regex> {
        let compile = || {
            RegexBuilder::new(&self.pattern)
                .backtrack_limit(*LIMITS.get(limit)?)
                .build()
                .ok()
        };
        self.regexes.get(limit)?.get_or_init(compile).as_ref()
    }

    /// Every match in `value`, joined with `" | "`; `value` unchanged when
    /// there is none, when a search passes the highest limit, or when `work`
    /// has run out.
    pub(crate) fn apply(&self, value: String, work: &mut MapWork) -> String {
        match self.find_all(&value, work) {
            Some(found) if !found.is_empty() => found.join(" | "),
            _ => value,
        }
    }

    /// As `Regex::find_iter`: an empty match just after a match is not one.
    fn find_all<'v>(&self, value: &'v str, work: &mut MapWork) -> Option<Vec<&'v str>> {
        let mut found = Vec::new();
        let mut last_end = None;
        let mut at = 0;
        while at <= value.len() {
            let Some(m) = self.find(value, at, work)? else {
                break;
            };
            at = m.end();
            if m.start() == m.end() {
                at = after_char(value, at);
                if last_end == Some(m.end()) {
                    continue;
                }
            }
            last_end = Some(m.end());
            found.push(m.as_str());
        }
        Some(found)
    }

    /// The first place from `at` on where a match can start; `None` when that
    /// is not known.
    fn first_place(
        label: &Label,
        value: &str,
        at: usize,
        work: &mut MapWork,
    ) -> Option<Option<usize>> {
        // A label that ends at `at` starts before it.
        let before = value[..at].char_indices().rev();
        let mut from = match label.before {
            Some(length) => before.take(length).last().map_or(at, |(start, _)| start),
            None => at,
        };
        loop {
            let found = label.regex.find_from_pos(value, from).ok()?;
            let passed = found.map_or(value.len(), |m| m.end()) - from;
            if !work.charge(SEARCH_COST + PLAIN_BYTE_COST * passed) {
                return None;
            }
            let Some(m) = found else {
                return Some(None);
            };
            let place = match label.before {
                Some(_) => m.end(),
                None => m.start(),
            };
            if place >= at {
                return Some(Some(place));
            }
            from = after_char(value, m.start());
        }
    }

    /// The first match from `at` on; `None` when that is not known.
    fn find<'v>(
        &self,
        value: &'v str,
        mut at: usize,
        work: &mut MapWork,
    ) -> Option<Option<Match<'v>>> {
        let Some(label) = &self.label else {
            // To search the rest to its end, once from the first place and
            // then from each, takes two steps for each byte.
            return self.search(value, at, 2, work);
        };
        while let Some(place) = Self::first_place(label, value, at, work)? {
            if let Some(m) = self.search(value, place, 1, work)? {
                return Some(Some(m));
            }
            at = after_char(value, place);
            if at > value.len() {
                break;
            }
        }
        Some(None)
    }

    /// One search from `at` on, or only at `at` for a pattern with a label.
    /// It is likely to take `steps` for each byte of the rest.
    fn search<'v>(
        &self,
        value: &'v str,
        at: usize,
        steps: usize,
        work: &mut MapWork,
    ) -> Option<Option<Match<'v>>> {
        let rest = value.len() - at;
        if !work.charge(SEARCH_COST) {
            return None;
        }
        let mut limit = 0;
        loop {
            let Some(backtracks) = LIMITS.get(limit) else {
                work.leave_out();
                return None;
            };
            if !work.charge(backtracks * BACKTRACK_COST) {
                return None;
            }
            if let Some(found) = self.run(self.regex(limit)?, value, at) {
                let cost = match found {
                    Some(m) if limit > 0 => BYTE_COST * (m.end() - at),
                    Some(m) => PLAIN_BYTE_COST * (m.end() - at),
                    // What was matched in vain was backtracked over.
                    None if limit > 0 => 0,
                    None => PLAIN_BYTE_COST * rest,
                };
                return work.charge(cost).then_some(found);
            }
            // When a few steps were not enough, that often is what it takes.
            limit += 1;
            if limit > LOW_LIMITS {
                let likely = LIMITS.partition_point(|&l| l < steps * rest);
                limit = limit.max(likely.min(LIMITS.len() - 1));
            }
        }
    }

    /// `None` when `regex` passed its limit.
    fn run<'v>(&self, regex: &Regex, value: &'v str, at: usize) -> Option<Option<Match<'v>>> {
        if self.label.is_none() {
            return regex.find_from_pos(value, at).ok();
        }
        let Some(found) = regex.captures_from_pos(value, at).ok()? else {
            return Some(None);
        };
        let failed = found.get(found.len() - 1).is_some();
        Some(found.get(0).filter(|_| !failed))
    }
}

/// Where the character after the one at `at` starts; past the end after the
/// last.
fn after_char(value: &str, at: usize) -> usize {
    at + value[at..].chars().next().map_or(1, char::len_utf8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refine(pattern: &str, value: &str) -> String {
        let mut work = MapWork::new(u64::MAX);
        let refined = Refine::new(pattern)
            .unwrap()
            .apply(value.to_owned(), &mut work);
        assert!(!work.incomplete());
        refined
    }

    /// `ApplyMap`'s Refine: every match (IgnoreCase), joined with " | ";
    /// no match leaves the value; an invalid pattern is ignored.
    #[test]
    fn refine_keeps_every_match() {
        assert_eq!(refine(r"(?<=, ).*(?=,)", "xp_cmdshell, 1, 0"), "1");
        assert_eq!(refine(r"(?<=, )[0-9]{1}$", "xp_cmdshell, 1, 0"), "0");
        assert_eq!(
            refine(r"^[a-zA-Z0-9 _-]{3,50}(?=,)", "xp_cmdshell, 1, 0"),
            "xp_cmdshell"
        );
        assert_eq!(refine(r"\d", "a1b2"), "1 | 2");
        assert_eq!(refine("abc", "xABCx"), "ABC", "case is ignored");
        assert_eq!(refine("abc", "none"), "none");
        assert!(Refine::new("(?<=-&gt;).*(?=))").is_none());
        assert!(Refine::new("(?<=x)y)(z").is_none());
    }

    /// The matches are `find_iter`'s, empty ones and long searches included.
    #[test]
    fn searching_in_steps_finds_what_one_search_does() {
        let long = format!("a, {}, b", "x é,y ".repeat(3000));
        for pattern in [
            "(?<=, )[^,\\d]+(?=,)",
            "(?<=x).*(?=,)",
            "(?<=x).*?(?=y)",
            "^(?<=).*?(?=\n)",
            "[a-z]*",
            "(?<=a)|é*",
            "$",
            "(?=x)",
            "(?<=NOTHING)x",
            "(?<=aa)[a ]*",
            "(?<=k)x",
            "(?<=a)x??",
            "(?<=a)(.)\\1",
            "(?<=x)|y",
            "a, (?=b)",
            "x*(?=y)",
            "aa(?=a)",
            "ab?(?=,)",
        ] {
            for value in [
                "",
                "x",
                "a, b, c,",
                "éé\nx\n",
                "aaaa  aaa",
                "\u{212A}xkx",
                &long,
            ] {
                let one = Regex::new(&format!("(?i){pattern}")).unwrap();
                let one: Vec<&str> = one.find_iter(value).map(|m| m.unwrap().as_str()).collect();
                let mut work = MapWork::new(u64::MAX);
                let refine = Refine::new(pattern).unwrap();
                assert_eq!(refine.find_all(value, &mut work), Some(one), "{pattern}");
            }
        }
    }

    /// Once work was left undone, all of it is: smaller values too.
    #[test]
    fn a_value_is_left_as_it_is_when_the_work_runs_out() {
        let refine = Refine::new("(?<=User = ).*(?=,)").unwrap();
        let long = format!("{}User = u,", "x".repeat(10_000));
        let mut work = MapWork::new(100_000);
        assert_eq!(refine.apply(long.clone(), &mut work), "u");
        assert!(!work.incomplete());
        assert_eq!(refine.apply(long.clone(), &mut work), long);
        assert!(work.incomplete());
        let short = "User = u,".to_owned();
        assert_eq!(refine.apply(short.clone(), &mut work), short);
    }

    /// A pattern that tries every pair of places ends, and gives the value.
    #[test]
    fn a_search_that_passes_the_highest_limit_finds_nothing() {
        let refine = Refine::new("[I]P:.*?(?=;)").unwrap();
        let value = "IP:".repeat(5000);
        let mut work = MapWork::new(u64::MAX);
        assert_eq!(refine.apply(value.clone(), &mut work), value);
        assert!(work.incomplete());
        // It does not end the work on other values.
        assert_eq!(refine.apply("IP:1;".to_owned(), &mut work), "IP:1");
    }
}
