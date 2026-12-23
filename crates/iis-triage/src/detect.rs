//! Sigma detections: a logged request as the rules see it, and the rows
//! written for the rules it matches.
//!
//! Rules are tested against the values **as logged**, not as IISTriage writes
//! them: a rule looking for a raw U+2028 has to find it, although every output
//! column shows `<U+2028>`.

use std::borrow::Cow;
use std::cell::OnceCell;
use std::cmp::Reverse;
use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::json;
use triage_core::timestamp::WinTimestamp;
use triage_sigma::{resolve_field, CompiledRule, Event, FieldKey, FieldValue, Hit, Level, RuleSet};

use crate::{clean_value, AccessRecord, HttpErrRecord};

/// Client addresses counted per rule. A scanner flood from more addresses
/// than this must not exhaust memory; the manifest names the rules it cut.
const MAX_CLIENT_IPS: usize = 1_000_000;

/// Addresses listed in `TopClientIps`.
const TOP_CLIENT_IPS: usize = 5;

/// Which value of a line holds each field a rule can name, for the lines
/// after one `#Fields:` directive.
#[derive(Debug, Default)]
pub(crate) struct Columns(Vec<(FieldKey, usize)>);

impl Columns {
    /// `fields` are the lowercase names of the directive.
    pub(crate) fn new(fields: &[String]) -> Self {
        let mut columns = Vec::with_capacity(fields.len());
        let mut headers = Vec::new();
        for (index, name) in fields.iter().enumerate() {
            match resolve_field(name) {
                Ok(key) => columns.push((key, index)),
                // A custom field, which IIS names freely. A rule can only ask
                // for it as a header, so it answers to those forms; they come
                // last, after any field logged under that very name.
                Err(_) => headers.extend(
                    ["cs", "sc", "s"]
                        .map(|prefix| format!("{prefix}({name})"))
                        .into_iter()
                        // Resolved like a rule's own field name, so that a
                        // bare `User-Agent` gets the key of `cs(User-Agent)`.
                        .filter_map(|header| resolve_field(&header).ok())
                        .map(|key| (key, index)),
                ),
            }
        }
        columns.append(&mut headers);
        Columns(columns)
    }
}

/// One line of a log, as the rules see it.
pub(crate) struct LoggedEvent<'a> {
    columns: &'a Columns,
    values: &'a [&'a str],
    line: &'a str,
    /// Stem and query joined, made when a rule first asks for `cs-uri`.
    uri: OnceCell<Option<String>>,
}

impl<'a> LoggedEvent<'a> {
    pub(crate) fn new(columns: &'a Columns, values: &'a [&'a str], line: &'a str) -> Self {
        LoggedEvent {
            columns,
            values,
            line,
            uri: OnceCell::new(),
        }
    }

    /// The first value logged for the field; `-` and a value missing from a
    /// short line are no value.
    fn logged(&self, key: &FieldKey) -> Option<&'a str> {
        self.columns
            .0
            .iter()
            .filter(|(known, _)| known == key)
            .filter_map(|(_, index)| self.values.get(*index).copied())
            .find(|value| *value != "-")
    }

    fn joined_uri(&self) -> Option<String> {
        let stem = self.logged(&FieldKey::CsUriStem);
        match (stem, self.logged(&FieldKey::CsUriQuery)) {
            (stem, Some(query)) => Some(format!("{}?{query}", stem.unwrap_or_default())),
            (stem, None) => stem.map(str::to_string),
        }
    }

    /// Stem and query of a whole URI, either of which may be empty.
    fn split_uri(&self) -> Option<(&'a str, &'a str)> {
        let uri = self.logged(&FieldKey::CsUri)?;
        Some(uri.split_once('?').unwrap_or((uri, "")))
    }
}

impl Event for LoggedEvent<'_> {
    /// Numbers are given as text too: they match a number in a rule either
    /// way, and this way nothing about how they were logged is lost.
    fn field(&self, key: &FieldKey) -> Option<FieldValue<'_>> {
        // Access logs hold stem and query, HTTPERR logs the whole URI; a rule
        // may ask for either form of both.
        self.logged(key)
            .or_else(|| match key {
                FieldKey::CsUri => self.uri.get_or_init(|| self.joined_uri()).as_deref(),
                FieldKey::CsUriStem => self.split_uri().map(|(stem, _)| stem),
                FieldKey::CsUriQuery => self.split_uri().map(|(_, query)| query),
                _ => None,
            })
            .filter(|value| !value.is_empty())
            .map(FieldValue::Str)
    }

    fn raw_line(&self) -> &str {
        self.line
    }

    /// They are pieces of it, split at whitespace, or `joined_uri`.
    fn values_in_raw_line(&self) -> bool {
        true
    }
}

/// A request, or connection-level entry, already read into its record.
#[derive(Clone, Copy)]
pub(crate) enum Logged<'a> {
    Access(&'a AccessRecord),
    HttpErr(&'a HttpErrRecord),
}

/// One rule matched by one line.
#[derive(Debug, Serialize)]
pub struct DetectionRecord<'a> {
    #[serde(rename = "Timestamp")]
    pub timestamp: WinTimestamp,
    #[serde(rename = "RuleId")]
    pub rule_id: String,
    #[serde(rename = "RuleTitle")]
    pub rule_title: String,
    #[serde(rename = "Level")]
    pub level: Level,
    /// Joined with `,`.
    #[serde(rename = "Tags")]
    pub tags: String,
    /// `builtin:sigmahq`, `builtin:suite` or the analyst's rule file.
    #[serde(rename = "RuleSource")]
    pub rule_source: String,
    /// Kept beside each match as the Detection Rule License asks; empty when
    /// the rule names no author.
    #[serde(rename = "RuleAuthor")]
    pub rule_author: String,
    /// The search identifiers and fields that matched, joined with `; `.
    #[serde(rename = "Matched")]
    pub matched: String,
    /// `True` when the rule matched only once values were percent-decoded.
    #[serde(rename = "Decoded")]
    pub decoded: &'static str,
    /// The dataset the line belongs to: `access` or `httperr`.
    #[serde(rename = "Dataset")]
    pub dataset: &'static str,
    #[serde(rename = "ClientIp")]
    pub client_ip: &'a str,
    #[serde(rename = "Method")]
    pub method: &'a str,
    /// Stem and query joined with `?`, or the `httperr` URI.
    #[serde(rename = "Uri")]
    pub uri: Cow<'a, str>,
    #[serde(rename = "Status")]
    pub status: Option<u64>,
    /// This and the fields down to `Host`, and `SiteName` to `Username`, are
    /// empty for `httperr`, which does not log them.
    #[serde(rename = "UserAgent")]
    pub user_agent: &'a str,
    #[serde(rename = "Referer")]
    pub referer: &'a str,
    #[serde(rename = "Host")]
    pub host: &'a str,
    #[serde(rename = "ServerIp")]
    pub server_ip: &'a str,
    #[serde(rename = "ServerPort")]
    pub server_port: Option<u64>,
    #[serde(rename = "SiteName")]
    pub site_name: &'a str,
    #[serde(rename = "ComputerName")]
    pub computer_name: &'a str,
    #[serde(rename = "Username")]
    pub username: &'a str,
    #[serde(rename = "ExtraFields")]
    pub extra_fields: &'a str,
    /// The whole line, always set here.
    #[serde(rename = "RawLine")]
    pub raw_line: String,
    #[serde(rename = "SourceFile")]
    pub source_file: &'a str,
    #[serde(rename = "LineNumber")]
    pub line_number: u64,
}

/// One rule that matched at least once in the run.
#[derive(Debug, Serialize)]
pub struct SummaryRecord {
    #[serde(rename = "RuleId")]
    pub rule_id: String,
    #[serde(rename = "RuleTitle")]
    pub rule_title: String,
    #[serde(rename = "Level")]
    pub level: Level,
    #[serde(rename = "RuleSource")]
    pub rule_source: String,
    #[serde(rename = "RuleAuthor")]
    pub rule_author: String,
    #[serde(rename = "Hits")]
    pub hits: u64,
    /// Over the hits that have a timestamp; empty when none has.
    #[serde(rename = "FirstSeen")]
    pub first_seen: WinTimestamp,
    #[serde(rename = "LastSeen")]
    pub last_seen: WinTimestamp,
    /// At most `MAX_CLIENT_IPS`.
    #[serde(rename = "DistinctClientIps")]
    pub distinct_client_ips: u64,
    /// `ip (hits)`, most hits first.
    #[serde(rename = "TopClientIps")]
    pub top_client_ips: String,
}

/// The text of a rule as columns, cleaned like logged values: it comes from a
/// YAML file and may hold line breaks.
struct RuleText {
    id: String,
    title: String,
    source: String,
    author: String,
}

impl RuleText {
    fn new(rule: &CompiledRule) -> Self {
        RuleText {
            id: clean_value(&rule.meta.id),
            title: clean_value(&rule.meta.title),
            source: clean_value(&rule.origin.to_string()),
            author: clean_value(rule.meta.author.as_deref().unwrap_or_default()),
        }
    }
}

impl<'a> Logged<'a> {
    /// The row for a rule this request matched. `event` is the same line.
    pub(crate) fn detection(
        self,
        rule: &CompiledRule,
        hit: &Hit,
        event: &LoggedEvent,
    ) -> DetectionRecord<'a> {
        let RuleText {
            id: rule_id,
            title: rule_title,
            source: rule_source,
            author: rule_author,
        } = RuleText::new(rule);
        let level = rule.meta.level;
        let tags = clean_value(&rule.meta.tags.join(","));
        let matched = clean_value(&hit.selections.join("; "));
        let decoded = if hit.decoded { "True" } else { "False" };
        let raw_line = clean_value(event.line);
        match self {
            Logged::Access(r) => DetectionRecord {
                timestamp: r.timestamp,
                rule_id,
                rule_title,
                level,
                tags,
                rule_source,
                rule_author,
                matched,
                decoded,
                dataset: "access",
                client_ip: &r.client_ip,
                method: &r.method,
                uri: if r.uri_query.is_empty() {
                    Cow::Borrowed(&r.uri_stem)
                } else {
                    Cow::Owned(format!("{}?{}", r.uri_stem, r.uri_query))
                },
                status: r.status,
                user_agent: &r.user_agent,
                referer: &r.referer,
                host: &r.host,
                server_ip: &r.server_ip,
                server_port: r.server_port,
                site_name: &r.site_name,
                computer_name: &r.computer_name,
                username: &r.username,
                extra_fields: &r.extra_fields,
                raw_line,
                source_file: &r.source_file,
                line_number: r.line_number,
            },
            Logged::HttpErr(r) => DetectionRecord {
                timestamp: r.timestamp,
                rule_id,
                rule_title,
                level,
                tags,
                rule_source,
                rule_author,
                matched,
                decoded,
                dataset: "httperr",
                client_ip: &r.client_ip,
                method: &r.method,
                uri: Cow::Borrowed(&r.uri),
                status: r.status,
                user_agent: "",
                referer: "",
                host: "",
                server_ip: &r.server_ip,
                server_port: r.server_port,
                site_name: "",
                computer_name: "",
                username: "",
                extra_fields: &r.extra_fields,
                raw_line,
                source_file: &r.source_file,
                line_number: r.line_number,
            },
        }
    }

    fn client_ip(self) -> &'a str {
        match self {
            Logged::Access(r) => &r.client_ip,
            Logged::HttpErr(r) => &r.client_ip,
        }
    }

    /// The time of the request, comparable and as written.
    fn seen(self) -> Option<Seen> {
        match self {
            Logged::Access(r) => r.when.map(|when| (when, r.timestamp)),
            Logged::HttpErr(r) => r.when.map(|when| (when, r.timestamp)),
        }
    }
}

type Seen = (DateTime<Utc>, WinTimestamp);

/// The hits of a run, by rule id.
#[derive(Debug, Default)]
pub(crate) struct Summary(HashMap<String, RuleHits>);

#[derive(Debug, Default)]
struct RuleHits {
    hits: u64,
    first: Option<Seen>,
    last: Option<Seen>,
    /// Hits by client address.
    clients: HashMap<String, u64>,
    /// Addresses were left out of `clients` for want of room.
    clients_capped: bool,
}

impl RuleHits {
    fn count_client(&mut self, client: &str, cap: usize) {
        if client.is_empty() {
            return;
        }
        if let Some(hits) = self.clients.get_mut(client) {
            *hits += 1;
        } else if self.clients.len() < cap {
            self.clients.insert(client.to_string(), 1);
        } else {
            self.clients_capped = true;
        }
    }

    fn top_clients(&self) -> String {
        let mut clients: Vec<(&String, &u64)> = self.clients.iter().collect();
        clients.sort_unstable_by_key(|(client, hits)| (Reverse(**hits), *client));
        clients
            .iter()
            .take(TOP_CLIENT_IPS)
            .map(|(client, hits)| format!("{client} ({hits})"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl Summary {
    pub(crate) fn add(&mut self, rule: &CompiledRule, logged: Logged) {
        // Looked up before it is inserted, so that only a rule's first hit
        // copies the id.
        if !self.0.contains_key(&rule.meta.id) {
            self.0.insert(rule.meta.id.clone(), RuleHits::default());
        }
        let Some(entry) = self.0.get_mut(&rule.meta.id) else {
            return;
        };
        entry.hits += 1;
        if let Some(seen) = logged.seen() {
            if entry.first.is_none_or(|first| seen.0 < first.0) {
                entry.first = Some(seen);
            }
            if entry.last.is_none_or(|last| seen.0 > last.0) {
                entry.last = Some(seen);
            }
        }
        entry.count_client(logged.client_ip(), MAX_CLIENT_IPS);
    }

    /// One row per rule that matched: the most severe first, then the most
    /// hits.
    pub(crate) fn rows(&self, rules: &RuleSet) -> Vec<SummaryRecord> {
        let mut rows: Vec<SummaryRecord> = rules
            .rules()
            .iter()
            .filter_map(|rule| {
                let entry = self.0.get(&rule.meta.id)?;
                let text = RuleText::new(rule);
                let time = |seen: Option<Seen>| seen.map_or(WinTimestamp::none(), |(_, ts)| ts);
                Some(SummaryRecord {
                    rule_id: text.id,
                    rule_title: text.title,
                    level: rule.meta.level,
                    rule_source: text.source,
                    rule_author: text.author,
                    hits: entry.hits,
                    first_seen: time(entry.first),
                    last_seen: time(entry.last),
                    distinct_client_ips: entry.clients.len() as u64,
                    top_client_ips: entry.top_clients(),
                })
            })
            .collect();
        rows.sort_by(|a, b| {
            (b.level, b.hits)
                .cmp(&(a.level, a.hits))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });
        rows
    }

    /// What the run manifest says about detection: the rules used and the hits
    /// of each that had any.
    pub(crate) fn manifest(&self, rules: &RuleSet, detections_only: bool) -> serde_json::Value {
        let loaded: Vec<_> = rules
            .rules()
            .iter()
            .map(|rule| {
                json!({
                    "id": rule.meta.id,
                    "title": rule.meta.title,
                    "level": rule.meta.level,
                    "source": rule.origin.to_string(),
                })
            })
            .collect();
        let replaced: Vec<_> = rules
            .replaced
            .iter()
            .map(|r| {
                json!({
                    "id": r.id,
                    "builtin_title": r.builtin_title,
                    "by": r.by.display().to_string(),
                })
            })
            .collect();
        let hits: BTreeMap<&String, u64> = self.0.iter().map(|(id, e)| (id, e.hits)).collect();
        let mut value = json!({
            "rules_loaded": loaded,
            "rules_skipped": rules.skipped,
            "replaced": replaced,
            "min_level": rules.min_level,
            "detections_only": detections_only,
            "hits": hits,
        });
        let mut capped: Vec<&String> = self
            .0
            .iter()
            .filter(|(_, entry)| entry.clients_capped)
            .map(|(id, _)| id)
            .collect();
        if !capped.is_empty() {
            // For these rules DistinctClientIps is the cap, not the count, and
            // TopClientIps only covers the addresses counted.
            capped.sort();
            value["client_ips_capped"] = json!(capped);
        }
        value
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use tempfile::TempDir;
    use triage_core::output::layout::OutputLayoutMode;
    use triage_core::output::router::{OutputRouter, RouterOptions};
    use triage_core::timestamp::TimeRange;
    use triage_core::tool::Tool;
    use triage_sigma::{load, RuleSetOptions};

    use super::*;
    use crate::{field_names, IisTool};

    /// The id of SigmaHQ's `web_sql_injection_in_access_logs.yml`.
    const SQLI: &str = "5513deaf-f49a-46c2-a6c8-3f111b5cb453";
    const ACCESS_HEAD: &str = "#Software: Microsoft Internet Information Services 10.0\n#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) cs(Referer) sc-status X-Forwarded-For\n";
    const HTTPERR_HEAD: &str = "#Software: Microsoft HTTP API 2.0\n#Fields: date time c-ip c-port s-ip s-port cs-version cs-method cs-uri sc-status s-siteid s-reason s-queuename\n";

    fn access(time: &str, client: &str, stem: &str, query: &str) -> String {
        format!("2026-12-09 {time} 10.0.0.5 GET {stem} {query} 443 - {client} Mozilla/5.0 - 200 192.0.2.1\n")
    }

    fn sqli(time: &str, client: &str) -> String {
        access(time, client, "/item.aspx", "id=1%20UNION%20SELECT%20name")
    }

    fn rule_text(id: &str, level: &str, detection: &str) -> String {
        format!("title: Rule {id}\nid: {id}\nauthor: Some One\nlevel: {level}\ntags:\n    - attack.t1190\n    - attack.initial-access\nlogsource:\n    category: webserver\ndetection:\n    selection:\n        {detection}\n    condition: selection\n")
    }

    fn rules(texts: &[String], builtin: bool) -> Arc<RuleSet> {
        let dir = TempDir::new().unwrap();
        for (i, text) in texts.iter().enumerate() {
            std::fs::write(dir.path().join(format!("{i}.yml")), text).unwrap();
        }
        let paths = if texts.is_empty() {
            Vec::new()
        } else {
            vec![dir.path().to_path_buf()]
        };
        let options = RuleSetOptions {
            builtin,
            paths,
            ..Default::default()
        };
        Arc::new(load(&options).unwrap())
    }

    fn detecting(rules: Arc<RuleSet>) -> IisTool {
        IisTool::new(TimeRange::default(), Some(rules), false)
    }

    /// The output of one run.
    struct Run {
        /// What each `parse` returned.
        written: Vec<u64>,
        out: TempDir,
    }

    fn run(tool: &IisTool, files: &[(&str, String)]) -> Run {
        let input = TempDir::new().unwrap();
        let paths: Vec<PathBuf> = files
            .iter()
            .map(|(name, body)| {
                let path = input.path().join(name);
                std::fs::write(&path, body).unwrap();
                path
            })
            .collect();
        run_paths(tool, &paths)
    }

    fn run_paths(tool: &IisTool, paths: &[PathBuf]) -> Run {
        let out = TempDir::new().unwrap();
        let mut router = OutputRouter::new(
            tool.binary_name(),
            tool.datasets(),
            RouterOptions {
                csv_root: Some(out.path().to_path_buf()),
                json_root: None,
                csvf: None,
                jsonf: None,
                pretty: false,
                overwrite: false,
                run_stamp: None,
                layout_mode: OutputLayoutMode::Velo,
            },
        )
        .unwrap();
        router.set_identity(triage_core::attribution::Identity::System);
        let written = paths
            .iter()
            .map(|path| tool.parse(path, &mut router).unwrap())
            .collect();
        tool.finish(&mut router).unwrap();
        router.finish().into_outcome().unwrap();
        Run { written, out }
    }

    impl Run {
        fn files(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(self.out.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }

        /// Header and rows of the dataset with this file-name ending.
        fn table(&self, suffix: &str) -> (csv::StringRecord, Vec<csv::StringRecord>) {
            let name = format!("IISTriage_results{suffix}.csv");
            assert!(self.files().contains(&name), "{:?}", self.files());
            let mut reader = csv::Reader::from_path(self.out.path().join(name)).unwrap();
            let header = reader.headers().unwrap().clone();
            (header, reader.records().map(Result::unwrap).collect())
        }

        /// One column of each row.
        fn column(&self, suffix: &str, column: &str) -> Vec<String> {
            let (header, rows) = self.table(suffix);
            let index = header.iter().position(|h| h == column).unwrap();
            rows.iter().map(|row| row[index].to_string()).collect()
        }

        fn detections(&self, column: &str) -> Vec<String> {
            self.column("_Detections", column)
        }

        fn summary(&self, column: &str) -> Vec<String> {
            self.column("_Detections_Summary", column)
        }
    }

    #[test]
    fn access_hit_writes_detection_row() {
        let tool = detecting(rules(&[], true));
        let body = format!(
            "{ACCESS_HEAD}{}{}",
            access("11:00:00", "203.0.113.7", "/default.aspx", "a=1"),
            sqli("11:02:34", "203.0.113.7")
        );
        let run = run(&tool, &[("u_ex261209.log", body)]);
        assert_eq!(run.written, [3], "two access rows and one detection");
        let (header, rows) = run.table("_Detections");
        assert_eq!(
            header.iter().collect::<Vec<_>>().join(","),
            "Timestamp,RuleId,RuleTitle,Level,Tags,RuleSource,RuleAuthor,Matched,Decoded,Dataset,\
             ClientIp,Method,Uri,Status,UserAgent,Referer,Host,ServerIp,ServerPort,SiteName,\
             ComputerName,Username,ExtraFields,RawLine,SourceFile,LineNumber"
        );
        assert_eq!(rows.len(), 1, "{rows:?}");
        for (column, value) in [
            ("Timestamp", "2026-12-09T11:02:34.0000000Z"),
            ("RuleId", SQLI),
            ("RuleTitle", "SQL Injection Strings In URI"),
            ("Level", "high"),
            ("Tags", "attack.initial-access,attack.t1190"),
            ("RuleSource", "builtin:sigmahq"),
            (
                "RuleAuthor",
                "Saw Win Naung, Nasreddine Bencherchali (Nextron Systems), Thurein Oo (Yoma Bank)",
            ),
            ("Matched", "selection:cs-method; keywords"),
            ("Decoded", "False"),
            ("Dataset", "access"),
            ("ClientIp", "203.0.113.7"),
            ("Method", "GET"),
            ("Uri", "/item.aspx?id=1%20UNION%20SELECT%20name"),
            ("Status", "200"),
            ("UserAgent", "Mozilla/5.0"),
            ("ServerPort", "443"),
            ("ExtraFields", r#"{"x-forwarded-for":"192.0.2.1"}"#),
            ("RawLine", sqli("11:02:34", "203.0.113.7").trim_end()),
            ("LineNumber", "4"),
        ] {
            assert_eq!(run.detections(column), [value], "{column}");
        }
        assert!(run.detections("SourceFile")[0].ends_with("u_ex261209.log"));
    }

    #[test]
    fn rules_see_raw_values_not_escaped_ones() {
        let tool = detecting(rules(
            &[rule_text(
                "raw",
                "high",
                "cs-uri-query|contains: \"\\u2028\"",
            )],
            false,
        ));
        let body = format!(
            "{ACCESS_HEAD}{}",
            access("11:02:34", "203.0.113.7", "/a", "x=\u{2028}#If")
        );
        let run = run(&tool, &[("u_ex261209.log", body)]);
        assert_eq!(run.detections("RuleId"), ["raw"]);
        assert_eq!(run.detections("Uri"), ["/a?x=<U+2028>#If"]);
        let raw_line = &run.detections("RawLine")[0];
        assert!(raw_line.contains("x=<U+2028>#If"), "{raw_line}");
        assert!(!raw_line.contains('\u{2028}'), "{raw_line}");
    }

    /// IIS logs the spaces of a user agent as `+`; rules are written with
    /// spaces.
    #[test]
    fn user_agent_rule_with_spaces_matches_the_logged_plus_form() {
        let tool = detecting(rules(
            &[rule_text(
                "nmap",
                "low",
                "cs-user-agent|contains: 'Nmap Scripting Engine'",
            )],
            false,
        ));
        let agent = "Mozilla/5.0+(compatible;+Nmap+Scripting+Engine)";
        let line = access("11:02:34", "203.0.113.7", "/a", "-").replace("Mozilla/5.0", agent);
        let run = run(&tool, &[("u_ex261209.log", format!("{ACCESS_HEAD}{line}"))]);
        assert_eq!(run.detections("RuleId"), ["nmap"]);
        assert_eq!(run.detections("Decoded"), ["True"]);
        assert_eq!(run.detections("UserAgent"), [agent], "written as logged");
    }

    #[test]
    fn httperr_rows_are_evaluated() {
        let tool = detecting(rules(
            &[
                rule_text("query", "low", "cs-uri-query|contains: passwd"),
                rule_text("stem", "low", "cs-uri-stem|endswith: /bad"),
                rule_text("reason", "low", "s-reason: BadRequest"),
                rule_text("agent", "low", "cs-user-agent|contains: ''"),
            ],
            false,
        ));
        let body = format!("{HTTPERR_HEAD}2026-12-09 12:00:01 203.0.113.7 51234 10.0.0.5 443 HTTP/1.1 GET /bad?f=passwd 400 1 BadRequest -\n");
        let run = run(&tool, &[("httperr1.log", body)]);
        assert_eq!(run.written, [4]);
        assert_eq!(run.detections("RuleId"), ["query", "stem", "reason"]);
        assert_eq!(run.detections("Dataset")[0], "httperr");
        assert_eq!(run.detections("Uri")[0], "/bad?f=passwd");
        assert_eq!(run.detections("ServerPort")[0], "443");
        assert_eq!(run.detections("Status")[0], "400");
    }

    #[test]
    fn detections_only_writes_no_access_dataset() {
        let tool = IisTool::new(TimeRange::default(), Some(rules(&[], true)), true);
        let body = format!("{ACCESS_HEAD}{}", sqli("11:02:34", "203.0.113.7"));
        let run = run(&tool, &[("u_ex261209.log", body)]);
        assert_eq!(run.written, [1]);
        assert_eq!(
            run.files(),
            [
                "IISTriage_results_Detections.csv",
                "IISTriage_results_Detections_Summary.csv"
            ]
        );
    }

    #[test]
    fn no_hits_writes_no_detection_files() {
        let tool = detecting(rules(&[], true));
        let body = format!(
            "{ACCESS_HEAD}{}",
            access("11:00:00", "203.0.113.7", "/default.aspx", "a=1")
        );
        let run = run(&tool, &[("u_ex261209.log", body)]);
        assert_eq!(run.files(), ["IISTriage_results.csv"]);
        let (name, value) = tool.manifest_extension().unwrap();
        assert_eq!(name, "detections");
        assert_eq!(value["hits"], json!({}));
        assert!(!value["rules_loaded"].as_array().unwrap().is_empty());
    }

    #[test]
    fn summary_aggregates_across_files() {
        let tool = detecting(rules(&[], true));
        // The later file first: first and last seen follow the timestamps.
        let run = run(
            &tool,
            &[
                (
                    "u_ex261210.log",
                    format!("{ACCESS_HEAD}{}", sqli("12:00:00", "203.0.113.8")),
                ),
                (
                    "u_ex261209.log",
                    format!("{ACCESS_HEAD}{}", sqli("11:00:00", "203.0.113.7")),
                ),
            ],
        );
        let (header, rows) = run.table("_Detections_Summary");
        assert_eq!(
            header.iter().collect::<Vec<_>>().join(","),
            "RuleId,RuleTitle,Level,RuleSource,RuleAuthor,Hits,FirstSeen,LastSeen,\
             DistinctClientIps,TopClientIps"
        );
        assert_eq!(rows.len(), 1, "{rows:?}");
        for (column, value) in [
            ("RuleId", SQLI),
            ("Level", "high"),
            ("RuleSource", "builtin:sigmahq"),
            ("Hits", "2"),
            ("FirstSeen", "2026-12-09T11:00:00.0000000Z"),
            ("LastSeen", "2026-12-09T12:00:00.0000000Z"),
            ("DistinctClientIps", "2"),
            ("TopClientIps", "203.0.113.7 (1), 203.0.113.8 (1)"),
        ] {
            assert_eq!(run.summary(column), [value], "{column}");
        }
        assert!(run.summary("RuleAuthor")[0].starts_with("Saw Win Naung"));
        let (_, value) = tool.manifest_extension().unwrap();
        assert_eq!(value["hits"], json!({ SQLI: 2 }));
    }

    #[test]
    fn summary_rows_are_ordered_and_list_the_top_five_addresses() {
        let tool = detecting(rules(
            &[
                rule_text("low", "low", "cs-method: GET"),
                rule_text("high-b", "high", "cs-uri-stem: /b"),
                rule_text("high-a", "high", "cs-uri-stem: /b"),
                rule_text("high-most", "high", "cs-uri-stem|startswith: /"),
            ],
            false,
        ));
        let mut body = ACCESS_HEAD.to_string();
        for client in 1..=6 {
            body += &access("11:00:00", &format!("192.0.2.{client}"), "/a", "-");
        }
        body += &access("11:00:00", "192.0.2.6", "/b", "-");
        // No client address and no time: a hit all the same.
        body += &access("oops", "-", "/b", "-");
        let run = run(&tool, &[("u_ex261209.log", body)]);
        assert_eq!(
            run.summary("RuleId"),
            ["high-most", "high-a", "high-b", "low"]
        );
        assert_eq!(run.summary("Hits"), ["8", "2", "2", "8"]);
        assert_eq!(run.summary("DistinctClientIps"), ["6", "1", "1", "6"]);
        assert_eq!(
            run.summary("TopClientIps")[0],
            "192.0.2.6 (2), 192.0.2.1 (1), 192.0.2.2 (1), 192.0.2.3 (1), 192.0.2.4 (1)"
        );
    }

    #[test]
    fn range_filters_before_detection() {
        let at = |s: &str| Some(s.parse::<DateTime<Utc>>().unwrap());
        let range = TimeRange {
            start: at("2026-12-09T10:00:00Z"),
            end: at("2026-12-09T11:00:00Z"),
        };
        let tool = IisTool::new(range, Some(rules(&[], true)), false);
        let body = format!(
            "{ACCESS_HEAD}{}{}{}",
            sqli("09:00:00", "203.0.113.7"),
            sqli("10:30:00", "203.0.113.7"),
            sqli("12:00:00", "203.0.113.7")
        );
        let run = run(&tool, &[("u_ex261209.log", body)]);
        assert_eq!(run.detections("LineNumber"), ["4"]);
        assert_eq!(run.summary("Hits"), ["1"]);
    }

    /// The golden files are what the version before detections wrote for the
    /// logs beside them. The paths are relative because `SourceFile` holds
    /// them; tests run in the crate's directory.
    #[test]
    fn detection_off_leaves_output_unchanged() {
        let golden = Path::new("tests/golden");
        let tool = IisTool::with_range(TimeRange::default());
        let paths = [
            PathBuf::from("tests/golden/u_ex261209.log"),
            PathBuf::from("tests/golden/httperr1.log"),
        ];
        let run = run_paths(&tool, &paths);
        assert_eq!(
            run.files(),
            ["IISTriage_results.csv", "IISTriage_results_HttpErr.csv"]
        );
        for (name, expected) in run.files().iter().zip(["access.csv", "httperr.csv"]) {
            let read = |path: PathBuf| String::from_utf8(std::fs::read(path).unwrap()).unwrap();
            assert_eq!(
                read(run.out.path().join(name)),
                read(golden.join(expected)),
                "{expected}"
            );
        }
        assert_eq!(tool.manifest_extension(), None);
    }

    #[test]
    fn manifest_describes_the_rules() {
        let replacement = rule_text(SQLI, "low", "cs-uri-stem: /never");
        let other = "title: Other\nid: other\nlogsource:\n    product: windows\ndetection:\n    a:\n        - b\n    condition: a\n";
        let set = rules(&[replacement, other.to_string()], true);
        let tool = IisTool::new(TimeRange::default(), Some(set.clone()), true);
        let (_, value) = tool.manifest_extension().unwrap();
        let loaded = value["rules_loaded"].as_array().unwrap();
        assert_eq!(loaded.len(), set.rules().len());
        let last = loaded.last().unwrap();
        assert_eq!(last["id"], SQLI);
        assert_eq!(last["title"], format!("Rule {SQLI}"));
        assert_eq!(last["level"], "low");
        assert!(last["source"].as_str().unwrap().ends_with("0.yml"));
        assert_eq!(value["rules_skipped"].as_array().unwrap().len(), 1);
        assert_eq!(value["replaced"][0]["id"], SQLI);
        assert_eq!(
            value["replaced"][0]["builtin_title"],
            "SQL Injection Strings In URI"
        );
        assert!(value["replaced"][0]["by"]
            .as_str()
            .unwrap()
            .ends_with("0.yml"));
        assert_eq!(value["min_level"], "informational");
        assert_eq!(value["detections_only"], true);
        assert_eq!(value.get("client_ips_capped"), None);
    }

    #[test]
    fn client_addresses_are_capped() {
        let mut hits = RuleHits::default();
        for client in ["a", "b", "c", "b", ""] {
            hits.count_client(client, 2);
        }
        assert_eq!(hits.clients.len(), 2);
        assert_eq!(hits.clients["b"], 2);
        assert!(hits.clients_capped);

        let set = rules(&[rule_text("x", "low", "cs-method: GET")], false);
        let summary = Summary(HashMap::from([("x".to_string(), hits)]));
        assert_eq!(
            summary.manifest(&set, false)["client_ips_capped"],
            json!(["x"])
        );
        assert_eq!(summary.rows(&set)[0].distinct_client_ips, 2);
    }

    fn value<'a>(event: &'a LoggedEvent, name: &str) -> Option<&'a str> {
        match event.field(&resolve_field(name).unwrap()) {
            Some(FieldValue::Str(value)) => Some(value),
            Some(FieldValue::Int(_)) => panic!("{name} is not given as logged"),
            None => None,
        }
    }

    #[test]
    fn access_fields_as_logged() {
        let columns = Columns::new(&field_names(
            "date time cs-method cs-uri-stem cs-uri-query cs(User-Agent) cs-username sc-status time-taken cs-host",
        ));
        let line = "2026-12-09 11:02:34 GET /a b=%20 Mozilla/5.0+(X11) - 200 15";
        let values: Vec<&str> = line.split(' ').collect();
        let event = LoggedEvent::new(&columns, &values, line);
        for (name, expected) in [
            ("date", Some("2026-12-09")),
            ("time", Some("11:02:34")),
            ("cs-uri-stem", Some("/a")),
            ("cs-uri-query", Some("b=%20")),
            ("cs-uri", Some("/a?b=%20")),
            ("cs-user-agent", Some("Mozilla/5.0+(X11)")),
            ("cs-username", None),
            ("sc-status", Some("200")),
            ("time-taken", Some("15")),
            // Named by the directive, but the line is short.
            ("cs-host", None),
            ("s-reason", None),
        ] {
            assert_eq!(value(&event, name), expected, "{name}");
        }
        assert_eq!(event.raw_line(), line);

        let line = "2026-12-09 11:02:34 GET /a -";
        let values: Vec<&str> = line.split(' ').collect();
        let event = LoggedEvent::new(&columns, &values, line);
        assert_eq!(value(&event, "cs-uri"), Some("/a"));
        assert_eq!(value(&event, "cs-uri-query"), None);
    }

    #[test]
    fn httperr_uri_is_split_at_the_first_question_mark() {
        let columns = Columns::new(&field_names("cs-uri s-reason"));
        for (uri, whole, stem, query) in [
            ("/a?b=c?d", Some("/a?b=c?d"), Some("/a"), Some("b=c?d")),
            ("/a", Some("/a"), Some("/a"), None),
            ("/a?", Some("/a?"), Some("/a"), None),
            ("-", None, None, None),
        ] {
            let values = [uri, "BadRequest"];
            let event = LoggedEvent::new(&columns, &values, uri);
            assert_eq!(value(&event, "cs-uri"), whole, "{uri}");
            assert_eq!(value(&event, "cs-uri-stem"), stem, "{uri}");
            assert_eq!(value(&event, "cs-uri-query"), query, "{uri}");
            assert_eq!(value(&event, "s-reason"), Some("BadRequest"));
        }
    }

    #[test]
    fn custom_headers_answer_to_either_name() {
        let line = "192.0.2.1 192.0.2.2 7";
        let values: Vec<&str> = line.split(' ').collect();
        let columns = Columns::new(&field_names("X-Forwarded-For cs(X-Real-IP) s-port"));
        let event = LoggedEvent::new(&columns, &values, line);
        assert_eq!(value(&event, "cs(X-Forwarded-For)"), Some("192.0.2.1"));
        assert_eq!(value(&event, "cs(X-Real-IP)"), Some("192.0.2.2"));
        assert_eq!(value(&event, "cs(Other)"), None);
        // A standard field is not a header of that name.
        assert_eq!(value(&event, "cs(s-port)"), None);

        // The name as the rule spells it wins, unless it has no value.
        let columns = Columns::new(&field_names("X-A cs(X-A)"));
        let event = LoggedEvent::new(&columns, &["bare", "full"], "");
        assert_eq!(value(&event, "cs(X-A)"), Some("full"));
        let event = LoggedEvent::new(&columns, &["bare", "-"], "");
        assert_eq!(value(&event, "cs(X-A)"), Some("bare"));

        // A header with a key of its own is found under that key.
        let columns = Columns::new(&field_names("User-Agent Referer Cookie Host"));
        let event = LoggedEvent::new(&columns, &["agent", "from", "k=v", "web"], "");
        for (name, expected) in [
            ("cs(User-Agent)", "agent"),
            ("cs-user-agent", "agent"),
            ("cs(Referer)", "from"),
            ("cs(Cookie)", "k=v"),
            ("cs(Host)", "web"),
            ("cs-host", "web"),
        ] {
            assert_eq!(value(&event, name), Some(expected), "{name}");
        }
    }

    /// Evaluating a set looks for the rules' text in the raw line first, which
    /// must not lose a rule that matches a value taken from it.
    #[test]
    fn a_rule_set_matches_what_its_rules_match_one_by_one() {
        let texts = [
            (
                "cs-uri|contains: '.aspx?id='",
                "0a1b2c3d-0000-4000-8000-000000000001",
            ),
            (
                "cs-uri-stem|endswith: 'x.aspx'",
                "0a1b2c3d-0000-4000-8000-000000000002",
            ),
            (
                "cs-uri-query|startswith: 'id=1 union'",
                "0a1b2c3d-0000-4000-8000-000000000003",
            ),
            (
                "cs(X-Probe)|contains: 'Zap Zap'",
                "0a1b2c3d-0000-4000-8000-000000000004",
            ),
            ("cs(X-Probe): null", "0a1b2c3d-0000-4000-8000-000000000005"),
        ]
        .map(|(detection, id)| rule_text(id, "low", detection));
        let set = rules(&texts, true);
        let access =
            field_names(" cs-method cs-uri-stem cs-uri-query cs(User-Agent) X-Probe sc-status");
        let httperr = field_names(" cs-method cs-uri sc-status s-reason");
        let mut hits = 0;
        for (fields, line) in [
            (
                &access,
                "GET /x.aspx id=1+UNION+SELECT+2 Mozilla/5.0 zap+zap 200",
            ),
            (
                &access,
                "GET /x%2Easpx id=1%20union%20select%202 Mozilla/5.0 zap%20zap 200",
            ),
            (&access, "GET /x.aspx - sqlmap/1.0 - 404"),
            (&access, "GET /a\u{2028}#If\u{201C} q - - 200"),
            (&access, "GET /shell.aspx"),
            (&httperr, "GET /x.aspx?id=1%20UNION%20SELECT 400 BadRequest"),
            (&httperr, "GET /%2e%2e/%2e%2e/web.config 400 URL"),
        ] {
            let columns = Columns::new(fields);
            let values: Vec<&str> = line.split_ascii_whitespace().collect();
            let event = LoggedEvent::new(&columns, &values, line);
            let together: Vec<&str> = set
                .evaluate(&event)
                .map(|(rule, _)| rule.meta.id.as_str())
                .collect();
            let each: Vec<&str> = set
                .rules()
                .iter()
                .filter(|rule| rule.evaluate(&event).is_some())
                .map(|rule| rule.meta.id.as_str())
                .collect();
            assert_eq!(together, each, "{line}");
            hits += each.len();
        }
        assert!(hits >= 15, "{hits}");
    }

    #[test]
    fn detection_is_total_over_odd_lines() {
        let percent = rule_text("percent", "low", "cs-uri-query|contains: \"%%%\"");
        let tool = detecting(rules(&[percent], true));
        let long = "%".repeat(1 << 20);
        let lines = [
            "data before any directive UNION SELECT\n".to_string(),
            ACCESS_HEAD.to_string(),
            "%\n".to_string(),
            "- - - - - - - - - - - -\n".to_string(),
            "2026-12-09 11:02:34 10.0.0.5 GET ? %4 %% - ? ?\n".to_string(),
            access("11:02:34", "203.0.113.7", "/a", &long),
        ];
        let run = run(&tool, &[("u_ex261209.log", lines.concat())]);
        assert_eq!(run.column("", "LineNumber").len(), 5);
        assert!(run.detections("RuleId").contains(&"percent".to_string()));
    }
}
