//! The shipped skill, `investigating-with-oxidelens` (ruling S12): its
//! budget, that every command and flag it teaches is one the tool has, that
//! it states the agent rules, that it names nothing but synthetic hosts,
//! and that `skill install` writes exactly the files in the source tree.

mod common;

use common::{inner, ox};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const SKILL_NAME: &str = "investigating-with-oxidelens";

/// The skill's folder in the source tree.
fn skill_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../skills")
        .join(SKILL_NAME)
}

/// Every file under `dir`, as its `/`-separated path under `dir`, with its
/// bytes.
fn files_under(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path.strip_prefix(root).unwrap();
                let name: Vec<String> = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect();
                out.insert(name.join("/"), std::fs::read(&path).unwrap());
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(dir, dir, &mut out);
    out
}

/// Every file of the skill as text.
fn skill_texts() -> BTreeMap<String, String> {
    let files = files_under(&skill_dir());
    assert!(files.len() >= 6, "the skill has its six files: {files:?}");
    files
        .into_iter()
        .map(|(name, bytes)| (name, String::from_utf8(bytes).unwrap()))
        .collect()
}

/// `SKILL.md` split into its frontmatter lines and its body.
fn frontmatter_and_body(text: &str) -> (Vec<&str>, &str) {
    let rest = text
        .strip_prefix("---\n")
        .expect("SKILL.md opens with a frontmatter line");
    let end = rest.find("\n---\n").expect("the frontmatter is closed");
    (
        rest[..end].lines().collect(),
        &rest[end + "\n---\n".len()..],
    )
}

#[test]
fn skill_md_is_within_its_budget() {
    let texts = skill_texts();
    let (front, body) = frontmatter_and_body(&texts["SKILL.md"]);
    assert!(
        front.contains(&"name: investigating-with-oxidelens"),
        "{front:?}"
    );
    let description = front
        .iter()
        .find_map(|l| l.strip_prefix("description: "))
        .expect("a description line");
    let chars = description.chars().count();
    assert!(
        (1..=1024).contains(&chars),
        "the description is {chars} characters; at most 1,024"
    );
    let words = body.split_whitespace().count();
    assert!(words <= 600, "the body is {words} words; at most 600");
}

/// The global options, which every command takes.
const GLOBAL_FLAGS: &[&str] = &["--case", "--as", "--json", "--help", "--version"];

/// Whether `help` names `flag` as an option: the flag followed by anything
/// but more of a flag's name, so `--row` is not found in `--rows`.
fn names_flag(help: &str, flag: &str) -> bool {
    help.match_indices(flag).any(|(at, _)| {
        !help[at + flag.len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    })
}

/// A long flag as written, without any `=value` and trailing punctuation.
fn flag_name(token: &str) -> Option<&str> {
    let name = token.split('=').next().unwrap_or(token);
    let name = name.trim_end_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '-'));
    let tail = name.strip_prefix("--")?;
    tail.starts_with(|c: char| c.is_ascii_lowercase())
        .then_some(name)
}

/// One `oxidelens …` invocation the skill writes: where, the words after
/// `oxidelens` (global options dropped), and its long flags.
struct Invocation {
    at: String,
    words: Vec<String>,
    flags: Vec<String>,
}

/// Every `oxidelens …` in `text`: the word `oxidelens` standing alone (not
/// inside `investigating-with-oxidelens` or `OXIDELENS_CASE`), read to the
/// end of its line or code span.
fn invocations(file: &str, text: &str) -> Vec<Invocation> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        for (at, _) in line.match_indices("oxidelens") {
            let before = line[..at].chars().next_back();
            let after = line[at + "oxidelens".len()..].chars().next();
            // At the end of a line or a code span too, so an invocation
            // wrapped across lines is caught as naming no command.
            let alone = before.is_none_or(|c| c.is_whitespace() || c == '`' || c == '(')
                && after.is_none_or(|c| c.is_whitespace() || c == '`');
            if !alone {
                continue;
            }
            let rest = &line[at + "oxidelens".len()..];
            let rest = rest.split('`').next().unwrap_or(rest);
            let mut tokens = rest.split_whitespace().peekable();
            // Global options may come before the command.
            while let Some(t) = tokens.peek() {
                match *t {
                    "--case" | "--as" => {
                        tokens.next();
                        tokens.next();
                    }
                    "--json" => {
                        tokens.next();
                    }
                    _ => break,
                }
            }
            let tokens: Vec<&str> = tokens.collect();
            let words = tokens
                .iter()
                .take_while(|t| {
                    t.starts_with(|c: char| c.is_ascii_lowercase())
                        && t.chars().all(|c| c.is_ascii_lowercase() || c == '-')
                })
                .map(|t| t.to_string())
                .collect();
            let flags = tokens
                .iter()
                .filter_map(|t| flag_name(t))
                .map(str::to_string)
                .collect();
            out.push(Invocation {
                at: format!("{file}:{}", n + 1),
                words,
                flags,
            });
        }
    }
    out
}

/// The longest leading run of `words` that is a command path.
fn command_of(words: &[String], paths: &BTreeSet<String>) -> Option<String> {
    (1..=words.len())
        .rev()
        .map(|n| words[..n].join(" "))
        .find(|p| paths.contains(p))
}

/// `oxidelens <path> --help`, the text inside its wrapper.
fn help_of(path: &str) -> String {
    let mut args: Vec<&str> = path.split(' ').collect();
    args.push("--help");
    let (code, v) = ox(&args);
    assert_eq!(code, 0, "{path} --help: {v}");
    inner(&v["data"]["untrusted"])["help"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn every_command_the_skill_names_exists() {
    let paths: BTreeSet<String> = oxl_cli::command_paths().into_iter().collect();
    let texts = skill_texts();
    let mut used: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    let mut unknown = Vec::new();
    let mut count = 0;
    for (file, text) in &texts {
        for inv in invocations(file, text) {
            count += 1;
            match command_of(&inv.words, &paths) {
                Some(path) => {
                    let entry = used.entry(path).or_default();
                    entry.extend(inv.flags.into_iter().map(|f| (f, inv.at.clone())));
                }
                None => unknown.push(format!("{}: oxidelens {}", inv.at, inv.words.join(" "))),
            }
        }
    }
    assert!(
        unknown.is_empty(),
        "not commands of oxidelens: {unknown:#?}"
    );
    // A scan that found nothing would pass for any text.
    assert!(count >= 20, "only {count} invocations found");

    let mut missing = Vec::new();
    for (path, flags) in &used {
        let help = help_of(path);
        for (flag, at) in flags {
            if !GLOBAL_FLAGS.contains(&flag.as_str()) && !names_flag(&help, flag) {
                missing.push(format!("{at}: oxidelens {path} has no {flag}"));
            }
        }
    }

    // A flag written on its own (`--reason`) is one some command takes.
    let (code, caps) = ox(&["capabilities"]);
    assert_eq!(code, 0);
    // The commands' descriptions, and the query options their `[QUERY]` stands for.
    let mut described: String = caps["data"]["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| format!("{} {}\n", c["name"], c["description"]))
        .collect();
    described.push_str(caps["data"]["query_options"].as_str().unwrap());
    for (file, text) in &texts {
        for (n, line) in text.lines().enumerate() {
            for token in line.split(|c: char| c.is_whitespace() || c == '`') {
                let Some(flag) = flag_name(token) else {
                    continue;
                };
                if !GLOBAL_FLAGS.contains(&flag) && !names_flag(&described, flag) {
                    missing.push(format!("{file}:{}: no command takes {flag}", n + 1));
                }
            }
        }
    }
    assert!(missing.is_empty(), "{missing:#?}");
}

/// Spec rules 1–7 for agents, and ruling S9's `--reason`: each by the
/// phrase `references/rules.md` states it with (case and line breaks
/// ignored, Markdown emphasis and code marks dropped).
const RULE_PHRASES: &[(&str, &str)] = &[
    (
        "rule 1: unreviewed, labelled, only the analyst removes the label",
        "only the analyst can remove that label",
    ),
    (
        "rule 2: a change to the analyst's work becomes a proposal",
        "becomes a proposal",
    ),
    (
        "rule 3: evidence is attached by row id",
        "attach evidence by row id",
    ),
    (
        "rule 4: evidence text comes inside the untrusted wrapper",
        "inside the untrusted wrapper",
    ),
    (
        "rule 5: no processing, no sources, no deciding a review",
        "you never decide a review",
    ),
    ("rule 6: per-call caps", "1,000 rows per call"),
    (
        "rule 7: the agent's name is a label, not authentication",
        "a label, not authentication",
    ),
    ("ruling S9: every review item takes --reason", "--reason"),
];

/// `text` lowercased, Markdown emphasis and code marks dropped, and every
/// run of whitespace one space.
fn normalised(text: &str) -> String {
    let plain: String = text
        .chars()
        .filter(|c| !matches!(c, '`' | '*'))
        .collect::<String>()
        .to_lowercase();
    plain.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn the_skill_states_the_hard_rules() {
    let texts = skill_texts();
    let rules = normalised(&texts["references/rules.md"]);
    let missing: Vec<&str> = RULE_PHRASES
        .iter()
        .filter(|(_, phrase)| !rules.contains(phrase))
        .map(|(rule, _)| *rule)
        .collect();
    assert!(missing.is_empty(), "rules.md does not state: {missing:#?}");
}

/// The synthetic names the public tree may use.
const HOSTS: &[&str] = &["WS01", "SRV01", "DC01"];
const DOMAIN: &str = "acme.local";
const IP_PREFIXES: &[&str] = &["203.0.113.", "198.51.100."];

/// Upper-case tokens shaped like a host name that are not one.
const NOT_HOSTS: &[&str] = &["SHA1", "SHA256", "MD5", "UTF-8", "XLSX"];

/// Endings that make a dotted token a domain name.
const TLDS: &[&str] = &[
    "local", "com", "net", "org", "corp", "lan", "internal", "intra", "io", "gov", "edu", "lab",
    "home", "ad", "co", "uk", "us", "de",
];

/// Whether an upper-case token looks like a host name: letters then a
/// digit (`WS01`, `ABC12`), or a letter run, a hyphen and a long tail
/// (`WIN-7F3K2Q`). One leading letter is an id (`T1059`, `E-12`, `S-1-5`).
fn host_like(token: &str) -> bool {
    if !token
        .chars()
        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '-')
    {
        return false;
    }
    let lead = token.chars().take_while(char::is_ascii_uppercase).count();
    if lead < 2 {
        return false;
    }
    let has_digit = token.chars().any(|c| c.is_ascii_digit());
    let hyphen_tail = token
        .split_once('-')
        .is_some_and(|(_, tail)| tail.len() >= 4);
    has_digit || hyphen_tail
}

fn ipv4(token: &str) -> bool {
    let parts: Vec<&str> = token.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 3 && p.parse::<u8>().is_ok())
}

/// Text that names a folder under a user's profile.
const PROFILE_MARKS: &[&str] = &[
    "\\users\\",
    "/users/",
    "/home/",
    "%userprofile%",
    "%appdata%",
    "%localappdata%",
    "~/",
    "~\\",
    "$home",
];

/// The options whose value names a host or a domain. `--name` names one
/// only in `host add` and `host edit`.
const NAMING_OPTIONS: &[&str] = &["--host", "--domain"];

/// Every value given to a host- or domain-naming option on `line` that is
/// neither a synthetic name nor a `<placeholder>`.
fn named_values_not_synthetic(line: &str) -> Vec<String> {
    let names_a_host_record = line.contains("host add") || line.contains("host edit");
    let tokens: Vec<&str> = line
        .split(|c: char| c.is_whitespace() || c == '`')
        .collect();
    let mut out = Vec::new();
    for pair in tokens.windows(2) {
        let option = pair[0].split('=').next().unwrap_or(pair[0]);
        let inline = pair[0].split_once('=').map(|(_, v)| v);
        let names = NAMING_OPTIONS.contains(&option) || (names_a_host_record && option == "--name");
        if !names {
            continue;
        }
        let raw = inline.unwrap_or(pair[1]);
        let value = raw.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('));
        // An option named in prose (`--host`, then a comma or a code mark)
        // carries no value.
        if !value.chars().any(|c| c.is_ascii_alphanumeric()) || value.starts_with('-') {
            continue;
        }
        let synthetic = HOSTS.contains(&value) || value == DOMAIN || value.starts_with('<');
        if !synthetic {
            out.push(format!("{option} {value}"));
        }
    }
    out
}

#[test]
fn the_skill_names_no_client_or_lab_identifier() {
    let mut found = Vec::new();
    for (file, text) in skill_texts() {
        for (n, line) in text.lines().enumerate() {
            let at = format!("{file}:{}", n + 1);
            let lower = line.to_lowercase();
            for mark in PROFILE_MARKS {
                if lower.contains(mark) {
                    found.push(format!("{at}: a profile path ({mark})"));
                }
            }
            for named in named_values_not_synthetic(line) {
                found.push(format!("{at}: {named}"));
            }
            let tokens =
                line.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')));
            for raw in tokens {
                let token = raw.trim_matches(|c| c == '.' || c == '-');
                if token.is_empty() {
                    continue;
                }
                if host_like(token) && !HOSTS.contains(&token) && !NOT_HOSTS.contains(&token) {
                    found.push(format!("{at}: host {token}"));
                }
                if ipv4(token) {
                    if !IP_PREFIXES.iter().any(|p| token.starts_with(p)) {
                        found.push(format!("{at}: address {token}"));
                    }
                } else if let Some((_, tld)) = token.rsplit_once('.') {
                    let lowered = token.to_lowercase();
                    if TLDS.contains(&tld.to_lowercase().as_str()) && lowered != DOMAIN {
                        found.push(format!("{at}: domain {token}"));
                    }
                }
            }
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}

/// What the private evals found agents getting wrong with the skill (ruling
/// R14-2), each by the file and phrase that now says it (normalised as
/// `normalised` does).
const EVAL_LESSONS: &[(&str, &str, &str)] = &[
    (
        "read every kind of an anchor's hits",
        "references/workflow.md",
        "then open each channel's next level with --parent",
    ),
    (
        "search before the main source starts",
        "references/workflow.md",
        "a time bound cannot see a relation without a typed primary time",
    ),
    (
        "untimed relations are searched again unbounded",
        "references/workflow.md",
        "search those again with no --from or --to, and read each hit's row for its own dates",
    ),
    (
        "an attention finding is a lead",
        "references/workflow.md",
        "a finding is a lead, like a severity: open its rows",
    ),
    (
        "every cited row id goes into the case",
        "SKILL.md",
        "every row id your report cites, coverage bounds included, goes into the case",
    ),
    (
        "cited rows are checked against the entries' evidence",
        "SKILL.md",
        "oxidelens evidence list --entry <id>",
    ),
    (
        "a hit is read in the column find names",
        "references/workflow.md",
        "a hit is in the column find names",
    ),
    (
        "an empty raw column does not make a row empty",
        "references/workflow.md",
        "never call a row empty or unreadable because another column is empty",
    ),
    (
        "an unresolved in-scope lead keeps the answer unknown",
        "references/rules.md",
        "a lead inside the question's scope that you did not resolve makes the answer \"unknown\", not a negative",
    ),
    (
        "a span is dated in its own cell, on every row",
        "references/report-template.md",
        "the span cell holds that row's own window: the first and last time per host and relation, written out in full on every row",
    ),
    (
        "a placeholder span means the row is not ready",
        "references/report-template.md",
        "\"as above\", \"same\", \"n/a\", \"all\", \"the host's span\", \"each artifact's own span\", \"not spanned\") means the row is not ready",
    ),
    (
        "an unread search or an unspanned host is a lead, not a negative",
        "references/report-template.md",
        "a search whose hits you did not read, and a host you did not span, are leads, not rows here",
    ),
    (
        "the span column is checked before the report is finished",
        "references/report-template.md",
        "read down the span column: every cell holds dates or \"untimed\"",
    ),
    (
        "an untimed relation is named as having no span",
        "references/report-template.md",
        "untimed: no span, presence only",
    ),
];

#[test]
fn the_skill_states_what_the_evals_taught() {
    let texts = skill_texts();
    let missing: Vec<&str> = EVAL_LESSONS
        .iter()
        .filter(|(_, file, phrase)| !normalised(&texts[*file]).contains(phrase))
        .map(|(lesson, ..)| *lesson)
        .collect();
    assert!(missing.is_empty(), "the skill does not say: {missing:#?}");
}

/// The command that gives one host's own span of a relation. `overview`'s
/// earliest and latest are across every host, so they never establish one
/// host's coverage; every place the skill sets the bar for a negative names
/// this instead. It narrows by `--host`, which the engine applies through
/// the column it records as the relation's host: that column is not always
/// `_triage_host` (a source with its own `_triage_host` gets
/// `_triage_host_1`), so the skill never groups or filters on it by name.
const PER_HOST_SPAN: &str = "oxidelens histogram <relation> --host <host>";

/// The host column guessed by name, which a renamed metadata column defeats.
const GUESSED_HOST_COLUMN: &str = "--by _triage_host";

#[test]
fn the_skill_takes_coverage_per_host() {
    let texts = skill_texts();
    let missing: Vec<&str> = [
        "SKILL.md",
        "references/workflow.md",
        "references/rules.md",
        "references/report-template.md",
    ]
    .into_iter()
    .filter(|file| !normalised(&texts[*file]).contains(PER_HOST_SPAN))
    .collect();
    assert!(
        missing.is_empty(),
        "these do not name `{PER_HOST_SPAN}` for coverage: {missing:?}"
    );
    // The absence step itself names it, and says why overview's times do not do.
    let workflow = normalised(&texts["references/workflow.md"]);
    let step = workflow
        .split("## 3. integrity before absence")
        .nth(1)
        .and_then(|rest| rest.split("## 4.").next())
        .expect("workflow.md has its absence step");
    assert!(step.contains(PER_HOST_SPAN), "{step}");
    assert!(step.contains("across all hosts"), "{step}");
    // Narrowing to a host goes through the engine's host role, never a name.
    let guessed: Vec<&String> = texts
        .iter()
        .filter(|(_, text)| normalised(text).contains(GUESSED_HOST_COLUMN))
        .map(|(file, _)| file)
        .collect();
    assert!(
        guessed.is_empty(),
        "{guessed:?} group on a guessed host column"
    );
    let rules = normalised(&texts["references/rules.md"]);
    assert!(
        rules.contains("never by guessing the name of a host column"),
        "rules.md does not say to narrow with --host"
    );
}

#[test]
fn the_installed_files_are_the_shipped_files() {
    let d = oxl_fixtures::tempdir().unwrap();
    let dir = d.path().join("skills");
    let (code, v) = ox(&["skill", "install", "--dir", &dir.to_string_lossy()]);
    assert_eq!(code, 0, "{v}");
    let installed = files_under(&dir.join(SKILL_NAME));
    let shipped = files_under(&skill_dir());
    assert_eq!(
        installed.keys().collect::<Vec<_>>(),
        shipped.keys().collect::<Vec<_>>(),
        "the same files"
    );
    for (name, bytes) in &shipped {
        assert!(installed[name] == *bytes, "{name} differs from the source");
        assert!(!bytes.contains(&b'\r'), "{name} has a carriage return");
    }
}

#[test]
fn the_scanners_catch_what_they_are_for() {
    // A command that is not one, a flag a command lacks, a lab host.
    let paths: BTreeSet<String> = oxl_cli::command_paths().into_iter().collect();
    let inv = invocations("t", "run `oxidelens entry frobnicate --rows 1`");
    assert_eq!(inv.len(), 1);
    assert_eq!(command_of(&inv[0].words, &paths), None);
    let inv = invocations(
        "t",
        "`oxidelens --as agent:x entry promote --rows 1 --reason x`",
    );
    assert_eq!(
        command_of(&inv[0].words, &paths).as_deref(),
        Some("entry promote")
    );
    assert_eq!(inv[0].flags, ["--rows", "--reason"]);
    assert!(invocations("t", "investigating-with-oxidelens and OXIDELENS_CASE").is_empty());
    let wrapped = invocations("t", "then `oxidelens\n  candidates --row 1`");
    assert_eq!(wrapped.len(), 1);
    assert_eq!(command_of(&wrapped[0].words, &paths), None);
    assert!(names_flag("--rows <ROWS>", "--rows"));
    assert!(!names_flag("--rows <ROWS>", "--row"));
    assert!(host_like("WS01") && host_like("WIN-7F3K2Q") && host_like("FS02"));
    assert!(!host_like("T1059") && !host_like("E-12") && !host_like("UTC"));
    assert!(ipv4("10.0.0.5") && !ipv4("1.2.3"));
    assert_eq!(
        named_values_not_synthetic("`oxidelens account add --name x --domain CORP`"),
        ["--domain CORP"]
    );
    assert_eq!(
        named_values_not_synthetic("oxidelens host add --name FILESRV --reason r"),
        ["--name FILESRV"]
    );
    assert_eq!(
        named_values_not_synthetic("find x --host=LAB1 --host <host>"),
        ["--host LAB1"]
    );
    assert!(named_values_not_synthetic("--domain acme.local --host WS01").is_empty());
    assert!(named_values_not_synthetic("account add --name svc_backup").is_empty());
    assert!(named_values_not_synthetic("`--host`, `--domain` and --host --rows").is_empty());
    assert!(named_values_not_synthetic("in SQL there is no `--host`: the column").is_empty());
}
