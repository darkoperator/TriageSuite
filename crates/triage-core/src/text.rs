//! Text out of the evidence, made safe to show.

/// `text` for a terminal: names in the evidence can hold characters that
/// control it, or that hide or reorder what follows. Those are escaped.
pub fn printable(text: &str) -> String {
    let is_unsafe = |c: char| {
        c.is_control()
            || matches!(
                c,
                '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{feff}'
                    | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{fff9}'..='\u{fffb}'
                    | '\u{e0000}'..='\u{e007f}'
            )
    };
    let mut plain = String::with_capacity(text.len());
    for c in text.chars() {
        if is_unsafe(c) {
            plain.extend(c.escape_default());
        } else {
            plain.push(c);
        }
    }
    plain
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_from_the_evidence_cannot_control_the_terminal() {
        let text = "a\u{1b}[2J\n\u{202e}b";
        assert_eq!(printable(text), "a\\u{1b}[2J\\n\\u{202e}b");
        // Ordinary text of any language stays as it is, composed or not.
        for text in ["\\ \"c\" 'd'", "\u{fc} u\u{308} \u{65e5}", ""] {
            assert_eq!(printable(text), text);
        }
    }
}
