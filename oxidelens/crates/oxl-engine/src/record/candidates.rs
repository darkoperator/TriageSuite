//! The account and IOC candidates a row offers when it is promoted: the
//! values of the columns `MAP` names for the row's relation, and its
//! evidence path, each validated as its record would be. The Timeline
//! sheet shows them for one-click linking; this module only reads. Nothing
//! is added to the case here.
//!
//! An entry's candidates (`entry_candidates`) are its evidence rows'
//! candidates, every row read, each record offered once, in the order of
//! their record keys (`CandidateKey`): a page resumes after the last key
//! of the page before it, so a call holds a page however many records the
//! entry's rows name.
//!
//! The row is read through `row_detail`, from its own source table, so a
//! superseded row offers what it holds and a removed source's row offers
//! nothing.

use super::accounts::find_account;
use super::entry::read_stored;
use super::iocs::find_ioc;
use super::validate::{check_line, validate_ioc, validate_sid, MAX_RECORD_NAME};
use super::{has_records, IocType, RecordKind};
use crate::annot::row_detail;
use crate::case::Case;
use crate::catalog;
use crate::error::{EngineError, Result};
use crate::listing::{check_limit, fetch_limit, Listing};
use crate::query::MAX_LIMIT;
use duckdb::{params, Connection};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// A record the row names, for the analyst to link: an account or an IOC.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct Candidate {
    /// `Account` or `Ioc`.
    pub kind: RecordKind,
    /// The IOC's type; `None` for an account.
    pub ioc_type: Option<IocType>,
    /// The IOC's value in canonical form (`validate_ioc`), or the account's
    /// name without its domain. Text from evidence.
    pub value: String,
    /// The account's domain, the part before the last `\`; `None` for an
    /// IOC and for an account written without one.
    pub domain: Option<String>,
    /// The account's SID, canonical (`validate_sid`), when the row gives
    /// one that validates; `None` otherwise and for an IOC.
    pub sid: Option<String>,
    /// The column the value was read from.
    pub column: String,
    /// The live record of this kind the case already has for the value (an
    /// account by name and domain, an IOC by type and value, ASCII case
    /// ignored); `None` when it has none, and always below case format 3,
    /// which has no records.
    pub existing_id: Option<i64>,
}

impl Candidate {
    /// The key of the record this candidate names: where it stands among
    /// an entry's candidates, and what `entry_candidates` takes as `after`
    /// to read the candidates past it.
    pub fn key(&self) -> CandidateKey {
        CandidateKey::of(
            self.kind,
            self.ioc_type,
            &self.value,
            self.domain.as_deref(),
        )
    }
}

/// Which record a candidate names, as the case's own uniqueness rules tell
/// records apart: its kind and type, and its value and domain with ASCII
/// case folded. Two candidates name the same record exactly when their
/// keys are equal (`same_record`).
///
/// The keys' order is the order `entry_candidates` lists in: by kind
/// (accounts before IOCs), then IOC type (S4's order), then value, then
/// domain (none first), the text compared by its folded bytes.
///
/// A key is `Candidate::key`'s. One written otherwise (a caller that
/// copies a candidate's kind, type, value and domain as they are) is
/// folded where it is read, so it stands where that candidate's key does.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct CandidateKey {
    /// `Account` or `Ioc`.
    pub kind: RecordKind,
    /// The IOC's type; `None` for an account.
    pub ioc_type: Option<IocType>,
    /// The candidate's value, ASCII case folded.
    pub value: String,
    /// The account's domain, ASCII case folded; `None` as the candidate's
    /// is.
    pub domain: Option<String>,
}

impl CandidateKey {
    /// The key of the record of this kind and type, value and domain,
    /// however they are spelled: the one place the text is folded.
    fn of(
        kind: RecordKind,
        ioc_type: Option<IocType>,
        value: &str,
        domain: Option<&str>,
    ) -> CandidateKey {
        CandidateKey {
            kind,
            ioc_type,
            value: value.to_ascii_lowercase(),
            domain: domain.map(str::to_ascii_lowercase),
        }
    }

    /// This key with its text folded, as `Candidate::key` writes it.
    fn folded(&self) -> CandidateKey {
        CandidateKey::of(
            self.kind,
            self.ioc_type,
            &self.value,
            self.domain.as_deref(),
        )
    }
}

/// Which relations a `MAP` entry reads.
#[derive(Debug, Clone, Copy)]
enum Relations {
    /// The relation of this name.
    Named(&'static str),
    /// Every relation whose name starts with this.
    Prefix(&'static str),
    /// Every relation whose name is this prefix, at least one character,
    /// and this suffix.
    Around(&'static str, &'static str),
}

impl Relations {
    fn hold(&self, relation: &str) -> bool {
        match *self {
            Relations::Named(name) => relation == name,
            Relations::Prefix(prefix) => relation.starts_with(prefix),
            Relations::Around(prefix, suffix) => {
                relation.len() > prefix.len() + suffix.len()
                    && relation.starts_with(prefix)
                    && relation.ends_with(suffix)
            }
        }
    }
}

/// What a `MAP` entry reads its column as.
#[derive(Debug, Clone, Copy)]
enum Take {
    /// An account written `D\N` or `N`; its SID from the column named, when
    /// there is one.
    Account { sid: Option<&'static str> },
    /// An account written `Target: D\N`, as EvtxTriage writes a logon's
    /// target account (ruling S6).
    LogonTarget,
    /// An ip written `NAME (IP)`, as EvtxECmd's logon maps write a remote
    /// host, or a bare address.
    RemoteAddress,
    /// An IOC of this type, when the value validates as one.
    Ioc(IocType),
    /// An account as a trace writes it (`trace_account`); its SID from the
    /// column named, when there is one.
    TraceAccount { sid: Option<&'static str> },
    /// The account a traced task runs as (`run_as`).
    RunAs,
    /// The program of a trace's action (`whole_image`).
    Image,
    /// The first file of a trace's share access (`share_file`).
    ShareFile,
    /// The target of a trace's edge, as what the column named says it is: an
    /// `address`, a `host` or a `service_account`. Of any other kind, and of
    /// none, nothing.
    Target { kind: &'static str },
}

/// The columns each relation's candidates come from, in the order they are
/// offered, by the names a real run's datasets carry. Beside these, every
/// relation's evidence path column offers a `file_path`.
const MAP: &[(Relations, &str, Take)] = &[
    (
        Relations::Named("evtxtriage_events"),
        "UserName",
        Take::Account { sid: None },
    ),
    (
        Relations::Named("evtxtriage_events"),
        "PayloadData1",
        Take::LogonTarget,
    ),
    (
        Relations::Named("evtxtriage_events"),
        "RemoteHost",
        Take::RemoteAddress,
    ),
    (
        Relations::Around("amcachetriage_", "_file_entries"),
        "SHA1",
        Take::Ioc(IocType::Sha1),
    ),
    // PETriage's `Hash` is the prefetch header hash, eight digits as the
    // tool writes it; only a 40-digit value is a SHA1.
    (
        Relations::Named("petriage_main"),
        "Hash",
        Take::Ioc(IocType::Sha1),
    ),
    (
        Relations::Named("browsertriage_downloads"),
        "Hash (SHA-256)",
        Take::Ioc(IocType::Sha256),
    ),
    (
        Relations::Named("browsertriage_downloads"),
        "Download URL",
        Take::Ioc(IocType::Url),
    ),
    (
        Relations::Named("browsertriage_history"),
        "URL",
        Take::Ioc(IocType::Url),
    ),
    (
        Relations::Prefix("retriage_typedurls_"),
        "Url",
        Take::Ioc(IocType::Url),
    ),
    (
        Relations::Prefix("srumetriage_"),
        "UserName",
        Take::Account { sid: Some("Sid") },
    ),
    // Of a trace only the columns that name one thing: none of `summary`,
    // `basis`, `command_line` and other text.
    (
        Relations::Named("trace_sessions"),
        "account",
        Take::TraceAccount { sid: Some("sid") },
    ),
    (
        Relations::Named("trace_sessions"),
        "from_ip",
        Take::Ioc(IocType::Ip),
    ),
    (
        Relations::Named("trace_actions"),
        "account",
        Take::TraceAccount {
            sid: Some("account_sid"),
        },
    ),
    (Relations::Named("trace_actions"), "run_as", Take::RunAs),
    (
        Relations::Named("trace_actions"),
        "from_ip",
        Take::Ioc(IocType::Ip),
    ),
    (Relations::Named("trace_actions"), "image", Take::Image),
    (
        Relations::Named("trace_actions"),
        "first_file",
        Take::ShareFile,
    ),
    (
        Relations::Named("trace_edges"),
        "account",
        Take::TraceAccount { sid: None },
    ),
    (
        Relations::Named("trace_edges"),
        "to",
        Take::Target { kind: "to_kind" },
    ),
];

/// What logon target text starts with (ruling S6).
pub(super) const TARGET: &str = "Target: ";

/// The account and IOC candidates row `row_id` offers, in `MAP`'s order
/// and its evidence path last, each once (the first column to offer it
/// names it). A value that does not validate as its kind is left out.
/// Read only: nothing is added, linked or changed. `NotFound` for a row
/// the case does not know.
pub fn candidates(case: &Case, row_id: i64) -> Result<Vec<Candidate>> {
    let mut out = row_offers(case, row_id)?;
    name_existing(case, &mut out)?;
    Ok(out)
}

/// `candidates` without `existing_id`: what row `row_id` offers, each
/// once, every `existing_id` `None`.
fn row_offers(case: &Case, row_id: i64) -> Result<Vec<Candidate>> {
    let row = row_detail(case, row_id)?;
    let text = |column: &str| -> Option<&str> {
        row.fields
            .iter()
            .find(|(name, _)| name == column)
            .and_then(|(_, cell)| cell.text.as_deref())
    };
    let mut out: Vec<Candidate> = Vec::new();
    for &(relations, column, take) in MAP {
        if !relations.hold(&row.relation) {
            continue;
        }
        let Some(value) = text(column) else {
            continue;
        };
        let with_sid = |(name, domain), sid: Option<&str>| {
            let sid = sid.and_then(text).and_then(|s| validate_sid(s).ok());
            account_candidate(name, domain, sid, column)
        };
        let found = match take {
            Take::Account { sid } => account(value).map(|a| with_sid(a, sid)),
            Take::LogonTarget => logon_target(value)
                .map(|(name, domain)| account_candidate(name, domain, None, column)),
            Take::RemoteAddress => ioc_candidate(IocType::Ip, value, column).or_else(|| {
                parenthesised(value).and_then(|ip| ioc_candidate(IocType::Ip, ip, column))
            }),
            Take::Ioc(t) => ioc_candidate(t, value, column),
            Take::TraceAccount { sid } => trace_account(value).map(|a| with_sid(a, sid)),
            Take::RunAs => run_as(value).map(|a| with_sid(a, None)),
            Take::Image => whole_image(value, text("kind"), text("command_line"))
                .and_then(|(t, file)| ioc_candidate(t, file, column)),
            Take::ShareFile => {
                share_file(value, text("name")).and_then(|(t, file)| ioc_candidate(t, file, column))
            }
            Take::Target { kind } => match text(kind) {
                Some("address") => ioc_candidate(IocType::Ip, value, column),
                // An address would validate as a host name.
                Some("host") if value.parse::<IpAddr>().is_err() => {
                    ioc_candidate(IocType::Hostname, value, column)
                }
                Some("service_account") => trace_account(value).map(|a| with_sid(a, None)),
                _ => None,
            },
        };
        offer(&mut out, found);
    }
    if let Some(path) = &row.evidence_path {
        if let Some(column) = catalog::relation(case, &row.relation)?.evidence_path_column {
            offer(&mut out, ioc_candidate(IocType::FilePath, path, &column));
        }
    }
    Ok(out)
}

/// Set each of `found`'s `existing_id`: the live record of the case it
/// names, if any. None below case format 3, which has no records.
fn name_existing(case: &Case, found: &mut [Candidate]) -> Result<()> {
    if has_records(case) {
        let conn = case.conn();
        for c in found {
            c.existing_id = match c.ioc_type {
                None => existing_account(conn, &c.value, c.domain.as_deref())?,
                Some(t) => find_ioc(conn, t, &c.value)?,
            };
        }
    }
    Ok(())
}

/// The candidates the evidence rows of entry `entry_id` offer (deleted or
/// not, as `evidence` lists them), each record once, in the order of
/// their keys (`CandidateKey`): the `limit` first of them, or with `after`
/// the `limit` first whose key is past it. `truncated` says more follow
/// the page; the next page is the one `after` the key of this page's last
/// candidate (`Candidate::key`), until a page is not `truncated`. An
/// `after` no candidate has is no mistake: the page starts past where it
/// would stand.
///
/// A record more than one row offers (the same key) is offered as the
/// first of them writes it, the rows in the order they were attached (then
/// by row id) and each row's candidates in `candidates`'s order: on
/// whichever page the record falls, its spelling, column and SID are that
/// row's.
///
/// Candidates are parsed and validated here, not in SQL, so every call
/// reads every evidence row of the entry, once, whichever page it is asked
/// for. What it holds is bounded by its page, not by the entry: of the
/// candidates past `after` it keeps the `limit + 1` with the smallest keys
/// seen so far and lets the rest go as they are read, and the row ids are
/// read `MAX_LIMIT` at a time. Only the page's candidates are looked up
/// for their `existing_id`. A row the case does not know offers nothing. A
/// case without the record tables has none. Read only. `NotFound` for an
/// unknown entry; `Invalid` for a `limit` of 0 or over `MAX_LIMIT`.
pub fn entry_candidates(
    case: &Case,
    entry_id: i64,
    limit: u32,
    after: Option<&CandidateKey>,
) -> Result<Listing<Candidate>> {
    #[cfg(feature = "test-support")]
    CANDIDATES_HELD.with(|n| n.set(None));
    check_limit(limit)?;
    if !has_records(case) {
        #[cfg(feature = "test-support")]
        CANDIDATES_HELD.with(|n| n.set(Some(0)));
        return Ok(Listing {
            items: Vec::new(),
            truncated: false,
        });
    }
    read_stored(case.conn(), entry_id)?;
    let after = after.map(CandidateKey::folded);
    let cap = usize::try_from(fetch_limit(limit)).unwrap_or(usize::MAX);
    // The `cap` smallest keys past `after` among the rows read so far,
    // each with the first candidate to have it.
    let mut kept: BTreeMap<CandidateKey, Candidate> = BTreeMap::new();
    #[cfg(feature = "test-support")]
    let mut most: usize = 0;
    for_each_offer(case, entry_id, |c| {
        let key = c.key();
        if after.as_ref().is_some_and(|a| key <= *a) || kept.contains_key(&key) {
            return;
        }
        if kept.len() >= cap {
            // Full: a key before the last one kept takes its place, and a
            // key after it is past the page. A key let go never comes
            // back, because the last key kept only ever moves down; so
            // the candidate kept for a key is its first.
            if kept.last_key_value().is_some_and(|(last, _)| key > *last) {
                return;
            }
            kept.pop_last();
        }
        kept.insert(key, c);
        #[cfg(feature = "test-support")]
        {
            most = most.max(kept.len());
        }
    })?;
    #[cfg(feature = "test-support")]
    CANDIDATES_HELD.with(|n| n.set(Some(most)));
    let mut page = Listing::from_fetched(kept.into_values().collect(), limit);
    name_existing(case, &mut page.items)?;
    Ok(page)
}

/// Call `f` with each candidate each evidence row of entry `entry_id`
/// offers (`row_offers`): the rows in the evidence order (attached, then
/// row id), a row's candidates in `candidates`'s order. A row the case
/// does not know is passed over. The row ids are read `MAX_LIMIT` at a
/// time.
fn for_each_offer<F>(case: &Case, entry_id: i64, mut f: F) -> Result<()>
where
    F: FnMut(Candidate),
{
    let mut stmt = case.conn().prepare(
        "SELECT row_id FROM ox.evidence WHERE entry_id = ? \
         ORDER BY attached_at, row_id LIMIT ? OFFSET ?",
    )?;
    let mut offset: u64 = 0;
    loop {
        let rows: Vec<i64> = stmt
            .query_map(params![entry_id, MAX_LIMIT, offset], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        for &row in &rows {
            match row_offers(case, row) {
                Ok(offers) => offers.into_iter().for_each(&mut f),
                Err(EngineError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        if rows.len() < MAX_LIMIT as usize {
            return Ok(());
        }
        offset += u64::try_from(rows.len()).unwrap_or(u64::MAX);
    }
}

#[cfg(feature = "test-support")]
thread_local! {
    /// The most candidates the last `entry_candidates` on this thread held
    /// at once. Per thread, so tests running at once do not see each
    /// other's.
    static CANDIDATES_HELD: std::cell::Cell<Option<usize>> =
        const { std::cell::Cell::new(None) };
}

/// The most candidates (each with its key) the last `entry_candidates` on
/// this thread held at once: at most its `limit` and one, whatever the
/// entry holds and wherever `after` stands. `None` before the first call
/// and after one that was refused. Built only with `test-support`.
#[cfg(feature = "test-support")]
pub fn entry_candidates_held() -> Option<usize> {
    CANDIDATES_HELD.with(std::cell::Cell::get)
}

/// The live account an account candidate names, as S6 matches accounts:
/// the one with its name and domain, else one with its name and no
/// domain, ASCII case ignored. `find_account` alone, the uniqueness rule,
/// would not let a domainless record stand for `D\N`.
fn existing_account(conn: &Connection, name: &str, domain: Option<&str>) -> Result<Option<i64>> {
    match find_account(conn, name, domain)? {
        Some(id) => Ok(Some(id)),
        None if domain.is_some() => find_account(conn, name, None),
        None => Ok(None),
    }
}

/// What the last ` (` … `)` of `text` holds, when `text` ends in one:
/// `203.0.113.7` of `WS01 (203.0.113.7)`.
fn parenthesised(text: &str) -> Option<&str> {
    let inner = text.strip_suffix(')')?;
    let (_, inside) = inner.rsplit_once(" (")?;
    Some(inside)
}

/// A logon's target account as EvtxTriage writes it, `Target: D\N` or
/// `Target: N` (ruling S6), read as `account` reads the part after
/// `Target: `; `None` when the text does not start so or that part is no
/// account (blank or `-`). The logon summary counts by this same reading.
pub(super) fn logon_target(text: &str) -> Option<(String, Option<String>)> {
    text.strip_prefix(TARGET).and_then(account)
}

/// `text` as an account: `(name, domain)` split at the last `\`, the
/// domain `None` when there is no `\` or it is blank or `-`. `None` when
/// the name is blank or `-` (EvtxTriage's "no account"), or either part
/// is one `upsert_account` would refuse.
fn account(text: &str) -> Option<(String, Option<String>)> {
    let (domain, name) = match text.rsplit_once('\\') {
        Some((domain, name)) => (Some(domain), name),
        None => (None, text),
    };
    if name.trim() == "-" {
        return None;
    }
    check_line("account name", name, MAX_RECORD_NAME, true).ok()?;
    let domain = domain.filter(|d| !d.trim().is_empty() && d.trim() != "-");
    if let Some(domain) = domain {
        check_line("domain", domain, MAX_RECORD_NAME, false).ok()?;
    }
    Some((name.to_string(), domain.map(str::to_string)))
}

/// `text` as an account of a trace, as `account` reads it. `None` when the
/// name is a SID, which a trace writes when no record gives the name.
fn trace_account(text: &str) -> Option<(String, Option<String>)> {
    account(text).filter(|(name, _)| {
        !name
            .get(..4)
            .is_some_and(|start| start.eq_ignore_ascii_case("S-1-"))
    })
}

/// The account of a task's `run_as`. A trace joins a task's principals with
/// `, `, and no Windows account has a comma in its name: with one it is not
/// known what the names are, so there is none.
fn run_as(text: &str) -> Option<(String, Option<String>)> {
    if text.contains(',') {
        return None;
    }
    trace_account(text)
}

/// `text` when it is the path of a file: a folder, as `C:`, and a name. A
/// path that goes through `.` or `..`, or has a quote in it, is none.
fn path_of_file(text: &str) -> Option<&str> {
    const SEPARATORS: [char; 2] = ['\\', '/'];
    let (folder, name) = text.rsplit_once(SEPARATORS)?;
    let has_both = !folder.trim_matches(SEPARATORS).trim().is_empty() && !name.trim().is_empty();
    let is_plain = !text.contains('"') && !text.split(SEPARATORS).any(|c| c == "." || c == "..");
    (has_both && is_plain).then_some(text)
}

/// `text` when it is the name of a file: it has an extension, of 1 to 10
/// ASCII letters or digits, and none of the characters of `<unknown
/// process>`, of a variable, of a command and of a drive: `C:evil.exe` is a
/// file in the folder that drive had then, which nothing tells. `Registry` is a process and no
/// file, and `Windows` at the root of a share a folder.
fn name_of_file(text: &str) -> Option<&str> {
    let (stem, extension) = text.rsplit_once('.')?;
    let is_extension =
        (1..=10).contains(&extension.len()) && extension.bytes().all(|b| b.is_ascii_alphanumeric());
    let is_name = !stem.trim().is_empty() && !text.contains(['<', '>', '%', '"', ':']);
    (is_extension && is_name).then_some(text)
}

/// `text` as a file and the type of its IOC: a path, or a name alone.
fn file(text: &str) -> Option<(IocType, &str)> {
    if text.contains(['\\', '/']) {
        path_of_file(text).map(|path| (IocType::FilePath, path))
    } else {
        name_of_file(text).map(|name| (IocType::FileName, name))
    }
}

/// The `image` of a trace's action. That of a `service` is cut out of its
/// `command`, and without quotes the cut can be wrong. Of a path with blanks
/// and no `.exe` only the start is there: `C:\Program` of
/// `C:\Program Files\Acme\drv.sys`. And an argument that ends in `.exe` is
/// taken in: `C:\drivers\my.sys helper.exe`. So without quotes it must be all
/// of the command or end in `.exe`, and its file name must have no blank.
/// `C:\a b\c.exe` stays ambiguous in theory: it can be `C:\a` with an argument.
fn whole_image<'a>(
    image: &'a str,
    kind: Option<&str>,
    command: Option<&str>,
) -> Option<(IocType, &'a str)> {
    let command = command.unwrap_or_default().trim();
    let in_quotes = || {
        let rest = command.strip_prefix('"')?.strip_prefix(image)?;
        rest.strip_prefix('"')
    };
    let name = image.rsplit(['\\', '/']).next().unwrap_or(image);
    let ends_well = command == image || name.to_ascii_lowercase().ends_with(".exe");
    let whole = kind != Some("service")
        || in_quotes().is_some()
        || ends_well && !name.contains(char::is_whitespace);
    file(image).filter(|_| whole)
}

/// The `first_file` of a trace's access to `share`. A path is relative to the
/// share, which the value does not name: files of two shares can give the
/// same one. The record does not say whether it is a file or a folder. What
/// is opened in `IPC$` is a pipe and neither.
fn share_file<'a>(text: &'a str, share: Option<&str>) -> Option<(IocType, &'a str)> {
    let share = share.unwrap_or_default().trim_end_matches('\\');
    let name = share.rsplit('\\').next().unwrap_or(share);
    if name.eq_ignore_ascii_case("IPC$") {
        return None;
    }
    file(text)
}

fn account_candidate(
    name: String,
    domain: Option<String>,
    sid: Option<String>,
    column: &str,
) -> Candidate {
    Candidate {
        kind: RecordKind::Account,
        ioc_type: None,
        value: name,
        domain,
        sid,
        column: column.to_string(),
        existing_id: None,
    }
}

/// `raw` as an IOC of type `t`, canonical; `None` when it does not
/// validate.
fn ioc_candidate(t: IocType, raw: &str, column: &str) -> Option<Candidate> {
    let value = validate_ioc(t, raw).ok()?;
    Some(Candidate {
        kind: RecordKind::Ioc,
        ioc_type: Some(t),
        value,
        domain: None,
        sid: None,
        column: column.to_string(),
        existing_id: None,
    })
}

/// Add `found` to `out` unless `out` already offers the same record
/// (`same_record`).
fn offer(out: &mut Vec<Candidate>, found: Option<Candidate>) {
    let Some(found) = found else {
        return;
    };
    if !out.iter().any(|c| same_record(c, &found)) {
        out.push(found);
    }
}

/// `a` and `b` name the same record: the same kind and type, and the same
/// value and domain with ASCII case ignored, as the case's own uniqueness
/// rules compare them. True exactly when their keys are equal
/// (`Candidate::key`), without making the keys.
fn same_record(a: &Candidate, b: &Candidate) -> bool {
    let same = |a: &Option<String>, b: &Option<String>| match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    };
    a.kind == b.kind
        && a.ioc_type == b.ioc_type
        && a.value.eq_ignore_ascii_case(&b.value)
        && same(&a.domain, &b.domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accounts_split_at_the_last_backslash() {
        let a = |t: &str| account(t);
        assert_eq!(a("jdoe"), Some(("jdoe".into(), None)));
        assert_eq!(a(r"ACME\jdoe"), Some(("jdoe".into(), Some("ACME".into()))));
        assert_eq!(a(r"a\b\jdoe"), Some(("jdoe".into(), Some(r"a\b".into()))));
        assert_eq!(a(r"-\jdoe"), Some(("jdoe".into(), None)));
        assert_eq!(a(r"\jdoe"), Some(("jdoe".into(), None)));
        for none in ["", " ", "-", r"-\-", r"ACME\", r"ACME\ ", "a\u{0}b"] {
            assert_eq!(a(none), None, "{none:?}");
        }
        assert_eq!(a(&"x".repeat(MAX_RECORD_NAME + 1)), None);
        assert!(a(&"x".repeat(MAX_RECORD_NAME)).is_some());
    }

    #[test]
    fn parenthesised_text() {
        assert_eq!(parenthesised("WS01 (203.0.113.7)"), Some("203.0.113.7"));
        assert_eq!(parenthesised("a (b) (::1)"), Some("::1"));
        assert_eq!(parenthesised("- (-)"), Some("-"));
        for none in ["", "WS01", "(1.2.3.4)", "WS01 (1.2.3.4", "WS01 (1.2.3.4) x"] {
            assert_eq!(parenthesised(none), None, "{none:?}");
        }
    }

    #[test]
    fn relation_patterns() {
        let around = Relations::Around("amcachetriage_", "_file_entries");
        assert!(around.hold("amcachetriage_associated_file_entries"));
        assert!(around.hold("amcachetriage_unassociated_file_entries"));
        assert!(!around.hold("amcachetriage_file_entries"));
        assert!(!around.hold("amcachetriage_program_entries"));
        let prefix = Relations::Prefix("retriage_typedurls_");
        assert!(prefix.hold("retriage_typedurls_ntuser_dat_default"));
        assert!(!prefix.hold("retriage_typedurls"));
        assert!(Relations::Named("petriage_main").hold("petriage_main"));
        assert!(!Relations::Named("petriage_main").hold("petriage_main_x"));
    }

    #[test]
    fn one_offer_per_record() {
        let mut out = Vec::new();
        offer(
            &mut out,
            Some(account_candidate(
                "jdoe".into(),
                Some("ACME".into()),
                None,
                "a",
            )),
        );
        offer(
            &mut out,
            Some(account_candidate(
                "JDOE".into(),
                Some("acme".into()),
                None,
                "b",
            )),
        );
        offer(
            &mut out,
            Some(account_candidate("jdoe".into(), None, None, "c")),
        );
        offer(
            &mut out,
            ioc_candidate(IocType::Url, "http://a.example/", "d"),
        );
        offer(
            &mut out,
            ioc_candidate(IocType::Url, "HTTP://A.example/", "e"),
        );
        offer(&mut out, None);
        let columns: Vec<&str> = out.iter().map(|c| c.column.as_str()).collect();
        assert_eq!(columns, ["a", "c", "d"]);
    }

    /// Candidates of every shape the map makes, some naming one record.
    fn shapes() -> Vec<Candidate> {
        let account = |name: &str, domain: Option<&str>| {
            account_candidate(name.into(), domain.map(str::to_string), None, "c")
        };
        let ioc = |t: IocType, raw: &str| ioc_candidate(t, raw, "c").unwrap();
        vec![
            account("jdoe", Some("ACME")),
            account("JDOE", Some("acme")),
            account("jdoe", None),
            account("Jdoe", None),
            account("jdoe", Some("CORP")),
            account("203.0.113.7", None),
            ioc(IocType::Ip, "203.0.113.7"),
            ioc(IocType::Url, "http://a.example/"),
            ioc(IocType::Url, "HTTP://A.example/"),
            ioc(IocType::Url, "http://a.example/B"),
            ioc(IocType::Url, "http://a.example/b"),
            ioc(IocType::FilePath, r"C:\Temp\a.exe"),
            ioc(IocType::FilePath, r"c:\temp\A.EXE"),
            ioc(IocType::FileName, "a.exe"),
        ]
    }

    #[test]
    fn keys_are_equal_exactly_when_the_record_is_the_same() {
        let all = shapes();
        let mut same = 0;
        for a in &all {
            for b in &all {
                assert_eq!(a.key() == b.key(), same_record(a, b), "{a:?} {b:?}");
                same += usize::from(same_record(a, b));
            }
        }
        // The premise: some pairs beside each with itself are one record,
        // and most are not.
        assert!(same > all.len() && same < all.len() * all.len(), "{same}");
    }

    #[test]
    fn keys_order_by_kind_type_value_then_domain_with_case_folded() {
        let account = |name: &str, domain: Option<&str>| {
            account_candidate(name.into(), domain.map(str::to_string), None, "c").key()
        };
        let ioc = |t: IocType, raw: &str| ioc_candidate(t, raw, "c").unwrap().key();
        let in_order = [
            account("amy", Some("CORP")),
            account("jdoe", None),
            account("JDOE", Some("acme")),
            account("jdoe", Some("Corp")),
            account("Zed", None),
            ioc(IocType::Ip, "203.0.113.7"),
            ioc(IocType::Url, "http://a.example/"),
            ioc(IocType::Sha1, &"a".repeat(40)),
            ioc(IocType::FilePath, r"C:\Temp\a.exe"),
        ];
        assert!(in_order.windows(2).all(|w| w[0] < w[1]), "{in_order:?}");
        assert_eq!(
            in_order[2],
            CandidateKey {
                kind: RecordKind::Account,
                ioc_type: None,
                value: "jdoe".into(),
                domain: Some("acme".into()),
            }
        );
        // A key written unfolded reads as the folded one.
        let unfolded = CandidateKey {
            kind: RecordKind::Account,
            ioc_type: None,
            value: "JDOE".into(),
            domain: Some("ACME".into()),
        };
        assert_ne!(unfolded, in_order[2]);
        assert_eq!(unfolded.folded(), in_order[2]);
        assert_eq!(in_order[2].folded(), in_order[2]);
    }

    /// The key as a caller sends it back: the JSON `Candidate::key`
    /// serialises reads as that key, the fields named as a candidate's
    /// are, and a field a key does not have is refused.
    #[test]
    fn a_key_reads_back_from_its_json() {
        let key = account_candidate("Jdoe".into(), Some("ACME".into()), None, "c").key();
        let json = serde_json::to_value(&key).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "kind": "account", "ioc_type": null, "value": "jdoe", "domain": "acme"
            })
        );
        assert_eq!(serde_json::from_value::<CandidateKey>(json).unwrap(), key);
        let ioc = ioc_candidate(IocType::FilePath, r"C:\Temp\a.exe", "c")
            .unwrap()
            .key();
        let json = serde_json::to_string(&ioc).unwrap();
        assert_eq!(serde_json::from_str::<CandidateKey>(&json).unwrap(), ioc);
        assert_eq!(ioc.ioc_type, Some(IocType::FilePath));
        let extra = serde_json::json!({
            "kind": "account", "ioc_type": null, "value": "jdoe", "domain": null, "sid": null
        });
        assert!(serde_json::from_value::<CandidateKey>(extra).is_err());
    }
}
