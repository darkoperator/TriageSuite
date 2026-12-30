//! Lines that fit the terminal, whatever the evidence holds.

use super::PageOptions;
use crate::action::text::one_line;
use crate::report::clock;
use chrono::{DateTime, Utc};
use std::fmt::Display;

/// Below this many columns, nothing of a command would be left beside its
/// time.
pub const MIN_WIDTH: usize = 60;
/// How much further in the lines are that continue one.
const HANG: usize = 4;
/// The least room for a command that is worth its place beside a time.
const ROOM: usize = 24;

pub(super) struct Page {
    out: String,
    width: usize,
    color: bool,
}

impl Page {
    pub fn new(opts: &PageOptions) -> Page {
        Page {
            out: String::new(),
            width: opts.width.max(MIN_WIDTH),
            color: opts.color,
        }
    }

    pub fn finish(self) -> String {
        self.out
    }

    /// Adds a line that is escaped and short enough.
    fn push(&mut self, indent: usize, line: &str) {
        self.out.extend(std::iter::repeat_n(' ', indent));
        self.out += line;
        self.out.push('\n');
    }

    /// Begins a section: its label, and what is in it.
    pub fn section(&mut self, label: &str, text: &str) {
        self.push(0, "");
        let from = self.out.len();
        self.text(0, &format!("{label} {text}"));
        self.bold(from, label.len());
    }

    /// A paragraph whose first `size` bytes are bold.
    pub fn title(&mut self, size: usize, text: &str) {
        let from = self.out.len();
        self.text(0, text);
        self.bold(from, size);
    }

    fn bold(&mut self, from: usize, size: usize) {
        if self.color {
            self.out.insert_str(from + size, "\u{1b}[0m");
            self.out.insert_str(from, "\u{1b}[1m");
        }
    }

    /// A paragraph, on as many lines as it needs. Nothing of it is cut.
    pub fn text(&mut self, indent: usize, text: &str) {
        let text = safe(text);
        let mut line = String::new();
        let mut used = 0;
        let mut at = indent;
        for word in text.split(' ').filter(|word| !word.is_empty()) {
            let mut word = word;
            while !word.is_empty() {
                let room = self.width.saturating_sub(at);
                let gap = usize::from(!line.is_empty());
                let size = columns(word);
                if size <= room.saturating_sub(used + gap) {
                    if gap > 0 {
                        line.push(' ');
                    }
                    line += word;
                    used += gap + size;
                    break;
                }
                if line.is_empty() {
                    // Too long for any line.
                    let (first, rest) = word.split_at(fitting(word, room));
                    self.push(at, first);
                    word = rest;
                } else {
                    self.push(at, &line);
                    line.clear();
                    used = 0;
                }
                at = indent + HANG;
            }
        }
        if !line.is_empty() {
            self.push(at, &line);
        }
    }

    /// `head`, then text of the evidence on one line, cut with `…` where there
    /// is no room, then `tail`, which is never cut.
    /// Returns what was shown of the evidence.
    pub fn fact(&mut self, indent: usize, head: &str, evidence: &str, tail: &str) -> String {
        let (head, evidence, tail) = (safe(head), safe(evidence), safe(tail));
        let room = self.width.saturating_sub(indent);
        let beside = |rest: usize| room.saturating_sub(rest);
        let (before, after) = (columns(&head) + 1, columns(&tail) + 2);
        let size = columns(&evidence);
        if size <= beside(before + after) {
            self.push(indent, &format!("{head} {evidence}  {tail}"));
            return evidence;
        }
        // A short tail stays at the end of the line.
        let shortest = size.min(ROOM * 2);
        if beside(before + after) >= shortest {
            let evidence = cut(&evidence, beside(before + after));
            self.push(indent, &format!("{head} {evidence}  {tail}"));
            return evidence;
        }
        let is_beside = beside(before) >= size.min(ROOM);
        let evidence = cut(&evidence, beside(if is_beside { before } else { HANG }));
        if is_beside {
            self.push(indent, &format!("{head} {evidence}"));
        } else {
            self.push(indent, &head);
            self.push(indent + HANG, &evidence);
        }
        self.text(indent + HANG, &tail);
        evidence
    }

    /// Text of the evidence, on one line.
    pub fn evidence(&mut self, indent: usize, head: &str, text: &str) {
        let text = safe(&format!("{head} {text}"));
        self.push(indent, &cut(&text, self.width.saturating_sub(indent)));
    }
}

/// `text` as one line. Blanks that could push the rest out of sight are one,
/// and control characters, and those that hide or reorder text, are escaped.
pub(super) fn safe(text: &str) -> String {
    let mut line = String::with_capacity(text.len());
    for c in text.chars() {
        if !c.is_whitespace() || c.is_control() {
            line.push(c);
        } else if !line.ends_with(' ') {
            line.push(' ');
        }
    }
    one_line(&line, usize::MAX)
}

/// [`safe`] text of at most `most` columns, with `…` where it was cut.
pub(super) fn brief(text: &str, most: usize) -> String {
    // An escape makes a character longer, never shorter.
    let start: String = text.chars().take(most.saturating_mul(4)).collect();
    if start.len() == text.len() {
        cut(&safe(text), most)
    } else {
        // Blanks alone can have been all of it.
        cut(&(safe(&start) + "…"), most)
    }
}

/// Cuts [`safe`] text, never within an escape.
fn cut(text: &str, most: usize) -> String {
    if columns(text) <= most {
        return text.to_owned();
    }
    let mut start = &text[..fitting(text, most.saturating_sub(1))];
    if let Some(at) = start.rfind(r"\u{") {
        if !start[at..].contains('}') {
            start = &start[..at];
        }
    }
    let start = start.trim_end_matches(['\\', ' ']);
    format!("{start}…")
}

/// How many bytes of `text` fit in so many columns; at least one character.
fn fitting(text: &str, most: usize) -> usize {
    let mut used = 0;
    for (at, c) in text.char_indices() {
        used += column(c);
        if used > most && at > 0 {
            return at;
        }
    }
    text.len()
}

pub(super) fn columns(text: &str) -> usize {
    text.chars().map(column).sum()
}

/// The columns a terminal gives a character: two for those of East Asia and
/// for pictures, by the property `East_Asian_Width` of Unicode.
fn column(c: char) -> usize {
    let is_wide = matches!(c,
        '\u{1100}'..='\u{115f}' | '\u{231a}'..='\u{231b}' | '\u{2329}'..='\u{232a}'
            | '\u{23e9}'..='\u{23ec}' | '\u{23f0}' | '\u{23f3}' | '\u{25fd}'..='\u{25fe}'
            | '\u{2614}'..='\u{2615}' | '\u{2630}'..='\u{2637}' | '\u{2648}'..='\u{2653}'
            | '\u{267f}' | '\u{268a}'..='\u{268f}' | '\u{2693}' | '\u{26a1}'
            | '\u{26aa}'..='\u{26ab}' | '\u{26bd}'..='\u{26be}' | '\u{26c4}'..='\u{26c5}'
            | '\u{26ce}' | '\u{26d4}' | '\u{26ea}' | '\u{26f2}'..='\u{26f3}' | '\u{26f5}'
            | '\u{26fa}' | '\u{26fd}' | '\u{2705}' | '\u{270a}'..='\u{270b}' | '\u{2728}'
            | '\u{274c}' | '\u{274e}' | '\u{2753}'..='\u{2755}' | '\u{2757}'
            | '\u{2795}'..='\u{2797}' | '\u{27b0}' | '\u{27bf}' | '\u{2b1b}'..='\u{2b1c}'
            | '\u{2b50}' | '\u{2b55}' | '\u{2e80}'..='\u{a4cf}' | '\u{a960}'..='\u{a97f}'
            | '\u{ac00}'..='\u{d7a3}' | '\u{f900}'..='\u{faff}' | '\u{fe10}'..='\u{fe19}'
            | '\u{fe30}'..='\u{fe6f}' | '\u{ff00}'..='\u{ff60}' | '\u{ffe0}'..='\u{ffe6}'
            | '\u{16fe0}'..='\u{18dff}' | '\u{1aff0}'..='\u{1b2ff}' | '\u{1f000}'..='\u{1faff}'
            | '\u{20000}'..='\u{3fffd}');
    if is_wide {
        2
    } else {
        1
    }
}

/// `2026-03-11T10:00:01Z to 10:19:02Z`, with the date once when it is one.
pub(super) fn when(first: DateTime<Utc>, last: DateTime<Utc>) -> String {
    let (from, to) = (clock(first), clock(last));
    if from == to {
        return from;
    }
    match (from.split_once('T'), to.split_once('T')) {
        (Some((day, _)), Some((same, time))) if day == same => format!("{from} to {time}"),
        _ => format!("{from} to {to}"),
    }
}

/// The first `most` of `items`, and how many more there are.
pub(super) fn list<T: Display>(items: impl IntoIterator<Item = T>, most: usize) -> String {
    let mut shown = Vec::new();
    let mut more = 0;
    for item in items {
        if shown.len() < most {
            shown.push(item.to_string());
        } else {
            more += 1;
        }
    }
    if more > 0 {
        shown.push(format!("+{more} more"));
    }
    shown.join(", ")
}

/// `1 line`, `2 lines`, `2 processes`.
pub(super) fn number(count: usize, one: &str) -> String {
    let plural = match one {
        _ if count == 1 => "",
        _ if one.ends_with('s') => "es",
        _ => "s",
    };
    format!("{count} {one}{plural}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cut_is_shown_and_never_within_an_escape() {
        assert_eq!(cut("abcdef", 6), "abcdef");
        assert_eq!(cut("abcdefg", 6), "abcde…");
        assert_eq!(cut(r"ab\u{202e}", 8), "ab…");
        assert_eq!(cut("\u{4e00}\u{4e00}\u{4e00}", 4), "\u{4e00}…");
        assert_eq!(brief("a\u{1b}b", 20), r"a\u{1b}b");
        assert_eq!(brief(&format!("a{}b", " ".repeat(500)), 10), "a…");
        assert_eq!(brief("", 0), "");
    }

    #[test]
    fn blanks_do_not_push_text_out_of_sight() {
        assert_eq!(safe("a  \u{a0}\u{3000}  b\n"), r"a b");
        assert_eq!(safe("a\n  b"), r"a\n b");
    }

    #[test]
    fn pictures_take_two_columns() {
        for wide in ["\u{231a}", "\u{23e9}", "\u{2614}", "\u{1f600}", "\u{4e00}"] {
            assert_eq!(columns(wide), 2, "{wide}");
        }
        assert_eq!(columns("a\u{2026}\u{2190}"), 3);
    }

    #[test]
    fn a_paragraph_wraps_and_loses_nothing() {
        for width in [0, 60, 61, 77] {
            let mut page = Page::new(&PageOptions {
                all: false,
                color: false,
                width,
            });
            let long = "x".repeat(300);
            let text = format!("one two {long} three \u{4e00}{}", " four".repeat(30));
            page.text(2, &text);
            let page = page.finish();
            let all = |text: &str| text.split_whitespace().collect::<String>();
            assert_eq!(all(&page), all(&text));
            let widest = page.lines().map(columns).max().unwrap();
            assert!(widest <= width.max(MIN_WIDTH), "{widest}");
        }
    }
}
