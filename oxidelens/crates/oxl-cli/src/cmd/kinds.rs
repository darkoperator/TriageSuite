//! What each write command changes, as the app's `case-changed` event names
//! it (ruling S4): a write over the bridge refreshes the open screens
//! exactly as the window's own write of the same kind does. Each entry
//! copies the kinds of the app command that makes the same change
//! (`oxl-app/src/cmd/*`, named beside it).
//!
//! Every command path is in exactly one of `WRITES` and `READS`, which the
//! tests below hold to `command_paths()`: a new command cannot be added
//! without saying which it is.

/// The kinds of the app's writes (`oxl-app/src/cmd/record.rs`, `case.rs`,
/// `notebook.rs`, `load.rs`).
const MARKS: &[&str] = &["marks"];
const TAGS: &[&str] = &["tags"];
const NOTES: &[&str] = &["notes"];
/// Which entries hold evidence, or whether one is reviewed (`REVIEW`).
const REVIEW: &[&str] = &["entries", "marks"];
/// A record's review state (`RECORD_STATUS`).
const RECORD_STATUS: &[&str] = &["records"];
/// `column_declare`, `primary_time_set` (`CATALOG`).
const CATALOG: &[&str] = &["catalog"];
/// The notebook's commands (`NOTEBOOK`).
const NOTEBOOK: &[&str] = &["notebook"];
/// What the analyst's decision on a review item touches (ruling R-P3): the
/// item may be an entry or a record, a mark batch, or a proposal whose
/// change is to any of them, so the kinds of all of those, and the review
/// queue itself.
const DECIDE: &[&str] = &["entries", "marks", "records", "review"];
/// An agent's withdrawal of its own proposal changes only the queue.
const QUEUE: &[&str] = &["review"];
/// The kinds of a write that, run by an agent, can add an item to the review
/// queue (ruling R9-1): the same kinds, and the queue itself.
const MARKS_Q: &[&str] = &["marks", "review"];
const ENTRY_Q: &[&str] = &["entries", "review"];
const REVIEW_Q: &[&str] = &["entries", "marks", "review"];
const RECORD_Q: &[&str] = &["records", "entries", "review"];
const LINK_Q: &[&str] = &["entries", "records", "review"];
/// A load (`load.rs` `KINDS`); a source removal changes the same lists.
const SOURCES: &[&str] = &["sources"];
/// Nothing in the case: `case compact` opens it as for a change only to
/// copy it.
const NOTHING: &[&str] = &[];

/// Every command that changes the case (`Ctx::write`), and its kinds.
pub const WRITES: &[(&str, &[&str])] = &[
    ("case compact", NOTHING),
    ("load run", SOURCES),
    ("load file", SOURCES),
    ("load trace", SOURCES),
    ("source remove", SOURCES),
    ("notebook add", NOTEBOOK),       // notebook_add
    ("notebook edit", NOTEBOOK),      // notebook_edit
    ("notebook move", NOTEBOOK),      // notebook_move
    ("notebook remove", NOTEBOOK),    // notebook_remove
    ("notebook import", NOTEBOOK),    // notebook_import
    ("mark set", MARKS_Q),            // mark_set
    ("mark clear", MARKS),            // mark_clear
    ("tag add", TAGS),                // tag_add
    ("tag remove", TAGS),             // tag_remove
    ("note add", NOTES),              // note_add
    ("note delete", NOTES),           // note_delete
    ("column declare", CATALOG),      // column_declare
    ("column primary-time", CATALOG), // primary_time_set
    ("entry add", ENTRY_Q),           // entry_new
    ("entry edit", ENTRY_Q),          // entry_edit
    ("entry status", REVIEW),         // entry_status
    ("entry delete", DECIDE),         // entry_delete
    ("entry promote", DECIDE),        // rows_promote
    ("entry attach", DECIDE),         // rows_attach
    ("entry detach", REVIEW_Q),       // evidence_detach
    ("host add", RECORD_Q),           // record_upsert
    ("host edit", RECORD_Q),          // record_upsert
    ("host delete", RECORD_Q),        // record_delete
    ("host merge", RECORD_Q),         // record_merge
    ("host status", RECORD_STATUS),   // record_status
    ("account add", RECORD_Q),
    ("account edit", RECORD_Q),
    ("account delete", RECORD_Q),
    ("account merge", RECORD_Q),
    ("account status", RECORD_STATUS),
    ("ioc add", RECORD_Q),
    ("ioc edit", RECORD_Q),
    ("ioc delete", RECORD_Q),
    ("ioc merge", RECORD_Q),
    ("ioc status", RECORD_STATUS),
    ("link add", LINK_Q),    // record_link
    ("link remove", LINK_Q), // record_unlink
    ("review accept", DECIDE),
    ("review reject", DECIDE),
    ("proposal withdraw", QUEUE),
];

/// Every command that changes nothing in the case. `case new` makes a new
/// case and `capabilities` reads none; the exports write files beside it, and
/// `skill install` writes the skill's folder, never the case.
pub const READS: &[&str] = &[
    "case new",
    "case info",
    "sources",
    "capabilities",
    "overview",
    "attention",
    "notebook list",
    "notebook show",
    "notebook export",
    "notebook run",
    "schema",
    "rows",
    "count",
    "groups",
    "histogram",
    "stack",
    "find",
    "around",
    "row",
    "query",
    "mark list",
    "tag list",
    "note list",
    "history",
    "entry list",
    "entry show",
    "evidence list",
    "host list",
    "host show",
    "account list",
    "account show",
    "account logons",
    "ioc list",
    "ioc show",
    "ioc sightings",
    "candidates",
    "export timeline",
    "export workbook",
    "export report",
    "review list",
    "review counts",
    "proposal list",
    "proposal show",
    "batch list",
    "batch rows",
    "skill install",
    "skill show",
];

/// The reads that write a file beside the case: run under the app's write
/// gate when the case is held (`Ctx::read_gated`), as the window's exports
/// are. Each is in `READS`: it changes nothing in the case.
pub const GATED_READS: &[&str] = &[
    "notebook export",
    "export timeline",
    "export workbook",
    "export report",
];

/// The `case-changed` kinds of write command `command`; `None` for a
/// command that is not a write.
pub fn of_write(command: &str) -> Option<&'static [&'static str]> {
    WRITES
        .iter()
        .find(|(path, _)| *path == command)
        .map(|(_, kinds)| *kinds)
}

/// Whether `command` is listed at all, as a write or as a read.
pub fn is_listed(command: &str) -> bool {
    READS.contains(&command) || of_write(command).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn every_command_path_is_a_write_or_a_read_and_not_both() {
        let writes: Vec<&str> = WRITES.iter().map(|(p, _)| *p).collect();
        let w: BTreeSet<&str> = writes.iter().copied().collect();
        let r: BTreeSet<&str> = READS.iter().copied().collect();
        assert_eq!(w.len(), writes.len(), "a write is listed twice");
        assert_eq!(r.len(), READS.len(), "a read is listed twice");
        assert!(
            w.is_disjoint(&r),
            "{:?}",
            w.intersection(&r).collect::<Vec<_>>()
        );
        let listed: BTreeSet<String> = w.union(&r).map(|s| s.to_string()).collect();
        let known: BTreeSet<String> = crate::command_paths().into_iter().collect();
        assert_eq!(
            known.difference(&listed).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "commands kinds.rs does not list"
        );
        assert_eq!(
            listed.difference(&known).collect::<Vec<_>>(),
            Vec::<&String>::new(),
            "kinds.rs lists commands the CLI does not have"
        );
    }

    /// Only kinds the window listens for: those the app's own writes emit.
    #[test]
    fn every_kind_is_one_the_app_emits() {
        let app = [
            "marks", "tags", "notes", "entries", "records", "catalog", "notebook", "sources",
            "review",
        ];
        for (path, kinds) in WRITES {
            for kind in *kinds {
                assert!(app.contains(kind), "{path}: {kind}");
            }
        }
        assert_eq!(of_write("mark set"), Some(MARKS_Q));
        assert_eq!(of_write("mark clear"), Some(MARKS));
        assert_eq!(of_write("rows"), None);
    }

    /// Ruling R9-1: every write an agent can make an item of the review queue
    /// with (a new entry or record, a mark batch, a proposal), and every
    /// decision, tells the window the queue changed.
    #[test]
    fn every_write_that_can_change_the_review_queue_says_so() {
        let mut queue: Vec<String> = [
            "mark set",
            "entry add",
            "entry edit",
            "entry delete",
            "entry promote",
            "entry attach",
            "entry detach",
            "link add",
            "link remove",
            "review accept",
            "review reject",
            "proposal withdraw",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        for kind in ["host", "account", "ioc"] {
            for verb in ["add", "edit", "delete", "merge"] {
                queue.push(format!("{kind} {verb}"));
            }
        }
        for (path, kinds) in WRITES {
            assert_eq!(
                kinds.contains(&"review"),
                queue.iter().any(|q| q == path),
                "{path}: {kinds:?}"
            );
        }
    }

    #[test]
    fn the_gated_reads_are_reads() {
        for path in GATED_READS {
            assert!(READS.contains(path), "{path}");
        }
    }

    /// The commands refused over the bridge are writes or `case new`.
    #[test]
    fn the_bridge_refused_commands_are_listed() {
        for path in crate::BRIDGE_REFUSED {
            assert!(of_write(path).is_some() || *path == "case new", "{path}");
        }
    }
}
