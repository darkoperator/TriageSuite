//! The case record: timeline entries, the rows attached to them as
//! evidence, and the host, account and IOC records linked to them.
//!
//! Every rule lives here, not in the CLI or the app: who may change an
//! entry (ruling S3: an agent only its own unreviewed ones, an analyst any),
//! what a field may hold, where an entry's time comes from (S8), and which
//! host record attaching a row links (S7). Every change writes its history
//! row in its own transaction.
//!
//! The record tables arrived with case format 3. A case opened read-only
//! below it has none of them: every reader here reads that absence as an
//! empty record, and every writer refuses (a read-write open has already
//! upgraded the case).

mod accounts;
mod candidates;
mod entry;
mod evidence;
mod export;
pub(crate) mod hosts;
mod iocs;
mod logons;
mod records;
mod state;
mod validate;

pub use entry::{
    delete_entry, edit_entry, entries, entry, new_entry, set_entry_status, Entry, EntryEdit,
    EntryLink, EntryOrder, EntryQuery, EntryStatus, MAX_DESCRIPTION, MAX_TECHNIQUES, MAX_TITLE,
};
pub use evidence::{
    attach_rows, detach_row, evidence, promote_rows, Evidence, EvidenceStanding, PromoteOutcome,
};

#[cfg(feature = "test-support")]
pub use candidates::entry_candidates_held;
pub use export::{export_report, export_timeline_csv, export_workbook};
#[cfg(feature = "test-support")]
pub use export::{
    export_report_before_rename, export_report_on_evidence, export_report_paused,
    export_timeline_csv_before_rename, export_timeline_csv_on_evidence, export_timeline_csv_paused,
    export_workbook_before_rename, export_workbook_on_evidence, export_workbook_paused,
    take_evidence_statements, take_largest_evidence_read,
};
#[cfg(feature = "test-support")]
pub use iocs::ioc_sightings_paused;

pub use accounts::{
    account_record, accounts, accounts_matching, accounts_ordered, upsert_account, AccountRecord,
    AccountSpec,
};
pub use candidates::{candidates, entry_candidates, Candidate, CandidateKey};
pub(crate) use hosts::{host_fold_sql, host_key};
pub use hosts::{
    host_record, hosts, hosts_matching, hosts_ordered, upsert_host, HostRecord, HostSpec,
};
pub(crate) use iocs::ioc_texts;
pub use iocs::{
    ioc_record, ioc_sightings, ioc_type_counts, iocs, upsert_ioc, IocQuery, IocRecord, IocSpec,
    IocTypeCount, Sightings,
};
pub use logons::{logon_summary, LogonCount, LogonOutcome, LogonSummary};
pub use records::{
    delete_record, link, merge_records, record_entries, set_record_status, unlink, RecordKind,
    RecordOrder, RecordOrderBy, RecordStatus,
};
pub use validate::{
    guess_ioc_type, validate_attack_id, validate_ioc, validate_sid, IocType, Privilege,
    MAX_IOC_VALUE, MAX_RECORD_LABEL, MAX_RECORD_NAME, MAX_RECORD_NOTE,
};

pub(crate) use state::{detach_there, holders, marks_relation, Holder, CURRENT_MARKS};

pub(crate) use entry::{
    delete_entry_in, deleted_change, edit_entry_in, entry_edit_from, entry_now, entry_version,
};
pub(crate) use evidence::{attach_rows_in, detach_row_in, evidence_present, first_unattachable};
pub(crate) use records::{
    delete_record_in, link_in, linked, merge_change, merge_records_in, record_live, record_now,
    record_version, unlink_in, upsert_record_in,
};

use crate::actor::Actor;
use crate::annot::{bind_ids, IDS_PER_STATEMENT};
use crate::case::Case;
use crate::error::{EngineError, Result};
use crate::review::REVIEW_FORMAT;
use duckdb::Connection;

/// The first case format with the record tables.
pub(crate) const RECORD_FORMAT: u32 = 3;

/// Who makes a change to the record, when, and why: what every writer here
/// takes once its transaction is open.
pub(crate) struct Act<'a> {
    pub actor: &'a Actor,
    /// The history stamp of every row the change writes.
    pub at: &'a str,
    /// The case's format: below `REVIEW_FORMAT` there is nowhere to store
    /// a proposal, and an agent's change to another's item stays refused.
    pub format: u32,
    /// The caller's reason (`--reason`), checked; stored only on a proposal.
    pub reason: Option<&'a str>,
}

/// How a change to an item goes in: written, or stored as a proposal for
/// an analyst to decide (ruling S6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
    Direct,
    Propose,
}

impl Act<'_> {
    /// The reason kept with what this change creates (`kept_reason`).
    pub(crate) fn agent_reason(&self) -> Option<&str> {
        kept_reason(self.actor, self.format, self.reason)
    }

    /// How this actor's change goes in, given `refusal`, the owner check's
    /// answer for the item: none is `Direct`; one is a proposal for an
    /// agent in a case that stores them, and stays the refusal otherwise.
    fn access(&self, refusal: Option<EngineError>) -> Result<Access> {
        match refusal {
            None => Ok(Access::Direct),
            Some(_) if self.actor.is_agent() && self.format >= REVIEW_FORMAT => Ok(Access::Propose),
            Some(e) => Err(e),
        }
    }
}

/// The reason kept with an entry or record `actor` creates (ruling S9): an
/// agent's own words, in a case that stores them (format 5); `None` for an
/// analyst, whose reason is checked and kept nowhere.
pub(crate) fn kept_reason<'r>(
    actor: &Actor,
    format: u32,
    reason: Option<&'r str>,
) -> Option<&'r str> {
    reason.filter(|_| actor.is_agent() && format >= REVIEW_FORMAT)
}

/// SQL reading the `agent_reason` of `alias`, a row of `ox.entry`,
/// `ox.host`, `ox.account` or `ox.ioc`, through the row's JSON: a case below
/// format 5, opened read-only, has no such column and reads `NULL`.
pub(crate) fn agent_reason_sql(alias: &str) -> String {
    format!("json_extract_string(to_json({alias}), '$.agent_reason')")
}

/// Keep `reason` as the agent's reason of the rows `ids` of `table` (one
/// of the four `agent_reason_sql` reads), in the caller's transaction.
pub(crate) fn store_agent_reason(
    conn: &Connection,
    table: &str,
    ids: &[i64],
    reason: &str,
) -> Result<()> {
    for chunk in ids.chunks(IDS_PER_STATEMENT) {
        let (fragment, bound) = bind_ids(chunk);
        conn.execute(
            &format!("UPDATE {table} SET agent_reason = ? WHERE id IN {fragment}"),
            duckdb::params![reason, bound],
        )?;
    }
    Ok(())
}

/// The fourteen ATT&CK Enterprise tactics, by name, in the matrix's order
/// (TA0043 Reconnaissance through TA0040 Impact), as
/// <https://attack.mitre.org/tactics/enterprise/> lists them. An entry's
/// tactic is one of these, spelled exactly so.
pub const TACTICS: [&str; 14] = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
];

/// The most characters of a Hosts or Accounts sheet's text filter.
const MAX_NAME_FILTER: usize = 1_000;

/// `Invalid` for a Hosts or Accounts text filter over `MAX_NAME_FILTER`
/// characters.
pub(crate) fn check_name_filter(text: &str) -> Result<()> {
    let n = text.chars().count();
    if n > MAX_NAME_FILTER {
        return Err(EngineError::Invalid(format!(
            "a record name filter is at most {MAX_NAME_FILTER} characters, not {n}"
        )));
    }
    Ok(())
}

/// How well `column` (SQL over a record) matches the text a list is
/// narrowed by, as an `ORDER BY` key ahead of the list's own order: `0` for
/// the whole text (case ignored), `1` for a value that starts with it, `2`
/// for one that holds it elsewhere, and `0` for every record when there is
/// no text. One ranking for the Hosts, Accounts and IOCs lists, so the
/// record typed in full comes first however many others hold it. It takes
/// `MATCH_RANK_PARAMS` bound values, each the text (or `NULL`).
pub(crate) fn match_rank(column: &str) -> String {
    format!(
        "CASE WHEN CAST(? AS VARCHAR) IS NULL THEN 0 \
         WHEN lower({column}) = lower(?) THEN 0 \
         WHEN starts_with(lower({column}), lower(?)) THEN 1 ELSE 2 END"
    )
}

/// How many values `match_rank`'s expression binds.
pub(crate) const MATCH_RANK_PARAMS: usize = 3;

/// Whether `case` has the record tables.
pub(crate) fn has_records(case: &Case) -> bool {
    case.format() >= RECORD_FORMAT
}

/// `Refused` for a case without the record tables, which only a read-only
/// open of an older case leaves; a writer is never reached on one, but says
/// why if it is.
fn require_records(case: &Case) -> Result<()> {
    if has_records(case) {
        return Ok(());
    }
    Err(EngineError::Refused(format!(
        "the case is format {}, opened read-only; it has no timeline until it is \
         opened for writing, which upgrades it",
        case.format()
    )))
}

/// `Invalid` unless `tactic` is one of `TACTICS`, spelled exactly so.
fn check_tactic(tactic: &str) -> Result<()> {
    if TACTICS.contains(&tactic) {
        return Ok(());
    }
    Err(EngineError::Invalid(format!(
        "{:?} is not an ATT&CK Enterprise tactic; one of {}",
        clip(tactic, 64),
        TACTICS.join(", ")
    )))
}

/// Whether `id` is an ATT&CK technique id, `T` and four ASCII digits,
/// optionally `.` and three more: `T1059`, `T1059.001`. Total: any text
/// gives an answer, and a non-ASCII digit is not a digit.
fn is_technique_id(id: &str) -> bool {
    let b = id.as_bytes();
    let digits = |range: std::ops::Range<usize>| b[range].iter().all(u8::is_ascii_digit);
    match b.len() {
        5 => b[0] == b'T' && digits(1..5),
        9 => b[0] == b'T' && digits(1..5) && b[5] == b'.' && digits(6..9),
        _ => false,
    }
}

/// The first `max` characters of `text`, for quoting outside input in an
/// error without repeating all of it.
fn clip(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((cut, _)) => format!("{}…", &text[..cut]),
        None => text.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn technique_ids() {
        for good in ["T1059", "T1059.001", "T0000", "T9999.999"] {
            assert!(is_technique_id(good), "{good}");
        }
        for bad in [
            "",
            "T",
            "T105",
            "T10599",
            "T1059.",
            "T1059.01",
            "T1059.0011",
            "t1059",
            "T105a",
            "T1059x001",
            "T١٠٥٩",
            "TA0001",
        ] {
            assert!(!is_technique_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn clip_cuts_on_a_character() {
        assert_eq!(clip("abc", 2), "ab…");
        assert_eq!(clip("ab", 2), "ab");
        assert_eq!(clip("éé", 1), "é…");
    }
}
