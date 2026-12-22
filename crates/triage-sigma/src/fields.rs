//! The field names a rule may use.

/// A field of a logged request.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FieldKey {
    CsMethod,
    CsUriStem,
    CsUriQuery,
    CsUri,
    CsUserAgent,
    CsReferer,
    CsCookie,
    CsHost,
    CsUsername,
    CsVersion,
    CIp,
    SIp,
    SPort,
    ScStatus,
    ScSubstatus,
    ScWin32Status,
    SSitename,
    SComputername,
    SReason,
    Date,
    Time,
    /// Any other accepted name, lowercased: a standard field, or a header form
    /// such as `cs(x-forwarded-for)`.
    Other(String),
}

const NAMED: &[(&str, FieldKey)] = &[
    ("cs-method", FieldKey::CsMethod),
    ("cs-uri-stem", FieldKey::CsUriStem),
    ("cs-uri-query", FieldKey::CsUriQuery),
    ("cs-uri", FieldKey::CsUri),
    ("cs-user-agent", FieldKey::CsUserAgent),
    ("cs(user-agent)", FieldKey::CsUserAgent),
    ("cs-referer", FieldKey::CsReferer),
    ("cs(referer)", FieldKey::CsReferer),
    ("cs-cookie", FieldKey::CsCookie),
    ("cs(cookie)", FieldKey::CsCookie),
    ("cs-host", FieldKey::CsHost),
    ("cs(host)", FieldKey::CsHost),
    ("cs-username", FieldKey::CsUsername),
    ("cs-version", FieldKey::CsVersion),
    ("c-ip", FieldKey::CIp),
    ("s-ip", FieldKey::SIp),
    ("s-port", FieldKey::SPort),
    ("sc-status", FieldKey::ScStatus),
    ("sc-substatus", FieldKey::ScSubstatus),
    ("sc-win32-status", FieldKey::ScWin32Status),
    ("s-sitename", FieldKey::SSitename),
    ("s-computername", FieldKey::SComputername),
    ("s-reason", FieldKey::SReason),
    ("date", FieldKey::Date),
    ("time", FieldKey::Time),
];

/// Names IIS and HTTP.sys log that have no key of their own.
const OTHER: &[&str] = &[
    "cs-bytes",
    "sc-bytes",
    "c-port",
    "s-siteid",
    "s-queuename",
    "streamid",
    "streamid_ex",
    "transport",
];

/// Identifiers of the W3C Extended Log File Format, section "Fields"
/// (<https://www.w3.org/TR/WD-logfile.html>), that take no prefix.
const W3C_BARE: &[&str] = &["date", "time", "time-taken", "bytes", "cached"];

/// Those that need one of [`W3C_PREFIXES`], as in `cs-uri-stem`.
const W3C_PREFIXED: &[&str] = &[
    "ip",
    "dns",
    "status",
    "comment",
    "method",
    "uri",
    "uri-stem",
    "uri-query",
];

/// The format's `x` prefix is left out: what follows it is up to each server.
const W3C_PREFIXES: &[&str] = &["c", "s", "r", "cs", "sc", "sr", "rs"];

/// Edits between an unknown name and the known one suggested for it.
const MAX_EDITS: usize = 3;

fn is_w3c(name: &str) -> bool {
    W3C_BARE.contains(&name)
        || name.split_once('-').is_some_and(|(prefix, identifier)| {
            W3C_PREFIXES.contains(&prefix) && W3C_PREFIXED.contains(&identifier)
        })
}

/// Every known name, those with a key of their own first.
fn known_names() -> impl Iterator<Item = String> {
    let prefixed = W3C_PREFIXES.iter().flat_map(|prefix| {
        W3C_PREFIXED
            .iter()
            .map(move |identifier| format!("{prefix}-{identifier}"))
    });
    NAMED
        .iter()
        .map(|(name, _)| *name)
        .chain(OTHER.iter().copied())
        .chain(W3C_BARE.iter().copied())
        .map(str::to_string)
        .chain(prefixed)
}

/// Resolves the field name of a rule, in any case. A name that is not known
/// is an error, so that a misspelled one does not quietly match nothing.
pub fn resolve_field(name: &str) -> Result<FieldKey, String> {
    let lower = name.to_ascii_lowercase();
    if let Some((_, key)) = NAMED.iter().find(|(known, _)| *known == lower) {
        return Ok(key.clone());
    }
    if OTHER.contains(&lower.as_str()) || is_w3c(&lower) || header_name(&lower).is_some() {
        return Ok(FieldKey::Other(lower));
    }
    let length = lower.chars().count();
    let nearest = known_names()
        // The lengths alone need that many edits; known names are ASCII.
        .filter(|known| length.abs_diff(known.len()) <= MAX_EDITS)
        .map(|known| (edit_distance(&lower, &known), known))
        .filter(|(edits, _)| *edits <= MAX_EDITS)
        .min_by_key(|(edits, _)| *edits);
    Err(match nearest {
        Some((_, known)) => format!("unknown field '{name}' (did you mean '{known}'?)"),
        None => format!("unknown field '{name}'"),
    })
}

/// The bare name in a lowercase header form: `x-forwarded-for` for
/// `cs(x-forwarded-for)`, and likewise for `sc(...)` and `s(...)`.
pub fn header_name(name: &str) -> Option<&str> {
    let (prefix, rest) = name.split_once('(')?;
    let bare = rest.strip_suffix(')')?;
    let valid = !bare.is_empty()
        && !bare.contains(|c: char| c.is_whitespace() || c.is_control() || matches!(c, '(' | ')'));
    (matches!(prefix, "cs" | "sc" | "s") && valid).then_some(bare)
}

/// Levenshtein distance.
fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, from) in a.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, to) in b.iter().enumerate() {
            let substituted = diagonal + usize::from(from != *to);
            diagonal = row[j + 1];
            row[j + 1] = substituted.min(diagonal + 1).min(row[j] + 1);
        }
    }
    row[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_names_resolve() {
        for (name, key) in [
            ("cs-method", FieldKey::CsMethod),
            ("cs-uri-stem", FieldKey::CsUriStem),
            ("cs-uri-query", FieldKey::CsUriQuery),
            ("cs-uri", FieldKey::CsUri),
            ("cs-user-agent", FieldKey::CsUserAgent),
            ("cs(User-Agent)", FieldKey::CsUserAgent),
            ("cs-referer", FieldKey::CsReferer),
            ("cs(Referer)", FieldKey::CsReferer),
            ("cs-cookie", FieldKey::CsCookie),
            ("cs(Cookie)", FieldKey::CsCookie),
            ("cs-host", FieldKey::CsHost),
            ("cs(Host)", FieldKey::CsHost),
            ("cs-username", FieldKey::CsUsername),
            ("cs-version", FieldKey::CsVersion),
            ("c-ip", FieldKey::CIp),
            ("s-ip", FieldKey::SIp),
            ("s-port", FieldKey::SPort),
            ("sc-status", FieldKey::ScStatus),
            ("sc-substatus", FieldKey::ScSubstatus),
            ("sc-win32-status", FieldKey::ScWin32Status),
            ("s-sitename", FieldKey::SSitename),
            ("s-computername", FieldKey::SComputername),
            ("s-reason", FieldKey::SReason),
            ("date", FieldKey::Date),
            ("time", FieldKey::Time),
            ("CS-Method", FieldKey::CsMethod),
        ] {
            assert_eq!(resolve_field(name), Ok(key), "{name}");
        }
    }

    #[test]
    fn other_standard_and_header_names_are_lowercased() {
        for name in [
            "cs-bytes",
            "sc-bytes",
            "time-taken",
            "c-port",
            "s-siteid",
            "s-queuename",
            "streamid",
            "streamid_ex",
            "transport",
            "cs(X-Forwarded-For)",
            "sc(Content-Type)",
            "s(SERVER_NAME)",
        ] {
            let lower = name.to_ascii_lowercase();
            assert_eq!(resolve_field(name), Ok(FieldKey::Other(lower)), "{name}");
        }
    }

    /// Source: W3C "Extended Log File Format", section "Fields",
    /// <https://www.w3.org/TR/WD-logfile.html>. `date`, `time`, `time-taken`,
    /// `bytes` and `cached` take no prefix; the other identifiers require one.
    #[test]
    fn w3c_extended_log_identifiers_resolve() {
        for name in "time-taken bytes cached \
            c-dns c-status c-comment c-method c-uri c-uri-stem c-uri-query \
            s-dns s-status s-comment s-method s-uri s-uri-stem s-uri-query \
            r-ip r-dns r-status r-comment r-method r-uri r-uri-stem r-uri-query \
            cs-ip cs-dns cs-status cs-comment \
            sc-ip sc-dns sc-comment sc-method sc-uri sc-uri-stem sc-uri-query \
            sr-ip sr-dns sr-status sr-comment sr-method sr-uri sr-uri-stem sr-uri-query \
            rs-ip rs-dns rs-status rs-comment rs-method rs-uri rs-uri-stem rs-uri-query"
            .split_whitespace()
        {
            assert_eq!(resolve_field(name), Ok(FieldKey::Other(name.into())));
        }
        // Those with a key of their own keep it.
        for (name, key) in [
            ("date", FieldKey::Date),
            ("time", FieldKey::Time),
            ("c-ip", FieldKey::CIp),
            ("s-ip", FieldKey::SIp),
            ("sc-status", FieldKey::ScStatus),
            ("cs-method", FieldKey::CsMethod),
            ("cs-uri", FieldKey::CsUri),
            ("cs-uri-stem", FieldKey::CsUriStem),
            ("cs-uri-query", FieldKey::CsUriQuery),
        ] {
            assert_eq!(resolve_field(name), Ok(key));
        }
        // A prefix where none belongs, none where one does, and typos.
        for bad in ["ip", "uri", "cs-cached", "cs-date", "x-ip", "-ip", "cs-"] {
            assert!(resolve_field(bad).is_err(), "{bad}");
        }
        assert_eq!(
            resolve_field("rs-comemnt").unwrap_err(),
            "unknown field 'rs-comemnt' (did you mean 'rs-comment'?)"
        );
    }

    #[test]
    fn unknown_names_are_errors() {
        assert_eq!(
            resolve_field("cs-user-agnet").unwrap_err(),
            "unknown field 'cs-user-agnet' (did you mean 'cs-user-agent'?)"
        );
        assert_eq!(
            resolve_field("CommandLine").unwrap_err(),
            "unknown field 'CommandLine'"
        );
        for bad in [
            "", "cs()", "cs( )", "cs(a b)", "cs(a", "cs(a))", "x(a)", "(a)", "é",
        ] {
            assert!(resolve_field(bad).is_err(), "{bad}");
        }
        assert!(resolve_field(&"x".repeat(1 << 20)).is_err());
    }

    #[test]
    fn header_names() {
        assert_eq!(header_name("cs(x-forwarded-for)"), Some("x-forwarded-for"));
        assert_eq!(header_name("cs-host"), None);
    }

    #[test]
    fn edit_distances() {
        assert_eq!(edit_distance("", "abc"), 3);
        assert_eq!(edit_distance("abc", "abc"), 0);
        assert_eq!(edit_distance("kitten", "sitting"), 3);
        assert_eq!(edit_distance("agnet", "agent"), 2);
    }
}
