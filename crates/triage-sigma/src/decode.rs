//! Percent-decoding of logged values.

use std::borrow::Cow;

use percent_encoding::percent_decode_str;

/// Decodes `%XX` escapes once, and with `plus_as_space` also turns `+` into a
/// space. `None` when the text has nothing to decode.
///
/// An incomplete or invalid escape is kept as it is; bytes that are not UTF-8
/// once decoded become U+FFFD.
pub fn percent_decode(s: &str, plus_as_space: bool) -> Option<Cow<'_, str>> {
    if plus_as_space && s.contains('+') {
        // Before the escapes, so that `%2B` stays a plus sign.
        let spaced = s.replace('+', " ");
        if !spaced.contains('%') {
            return Some(Cow::Owned(spaced));
        }
        let decoded = percent_decode_str(&spaced).decode_utf8_lossy().into_owned();
        return Some(Cow::Owned(decoded));
    }
    s.contains('%')
        .then(|| percent_decode_str(s).decode_utf8_lossy())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_once() {
        assert_eq!(percent_decode("%27%20or", false).unwrap(), "' or");
        assert_eq!(percent_decode("%2e%2E%2f", false).unwrap(), "../");
        assert_eq!(percent_decode("%2527", false).unwrap(), "%27");
        assert_eq!(percent_decode("%C3%A9", false).unwrap(), "é");
    }

    #[test]
    fn plus_is_a_space_only_when_asked() {
        assert_eq!(percent_decode("a+b%2Bc", true).unwrap(), "a b+c");
        assert_eq!(percent_decode("a+b%2Bc", false).unwrap(), "a+b+c");
        assert_eq!(percent_decode("a+b", true).unwrap(), "a b");
    }

    #[test]
    fn nothing_to_decode_is_none() {
        assert_eq!(percent_decode("", true), None);
        assert_eq!(percent_decode("plain", true), None);
        assert_eq!(percent_decode("a+b", false), None);
    }

    #[test]
    fn invalid_escapes_stay_and_invalid_utf8_is_lossy() {
        for text in ["%", "%4", "%ZZ", "%4G", "%%", "é%"] {
            assert_eq!(percent_decode(text, false).unwrap(), text);
        }
        assert_eq!(percent_decode("%%41", false).unwrap(), "%A");
        assert_eq!(percent_decode("a%FFb", false).unwrap(), "a\u{FFFD}b");
    }
}
