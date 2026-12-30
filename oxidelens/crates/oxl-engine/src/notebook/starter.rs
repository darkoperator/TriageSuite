//! The triage starter set: one SQL file per query under `starter/`,
//! compiled in. `FILES` is the one list of them; a test holds it to the
//! directory, so a file added there and not here (or the reverse) fails the
//! build's tests rather than going missing.

use super::fill::params_of;
use super::{NotebookQuery, NotebookSet};
use crate::error::{EngineError, Result};

/// Every starter file, by stem, in file-name order: the order the notebook
/// lists them.
const FILES: [(&str, &str); 27] = [
    ("01-inventory", include_str!("starter/01-inventory.sql")),
    (
        "02-row_counts_and_spans",
        include_str!("starter/02-row_counts_and_spans.sql"),
    ),
    (
        "03-channel_coverage",
        include_str!("starter/03-channel_coverage.sql"),
    ),
    ("04-log_cleared", include_str!("starter/04-log_cleared.sql")),
    (
        "05-channel_window",
        include_str!("starter/05-channel_window.sql"),
    ),
    (
        "06-blackout_gap",
        include_str!("starter/06-blackout_gap.sql"),
    ),
    ("07-record_gap", include_str!("starter/07-record_gap.sql")),
    (
        "08-conversion_failures",
        include_str!("starter/08-conversion_failures.sql"),
    ),
    ("09-tool_failed", include_str!("starter/09-tool_failed.sql")),
    (
        "10-tool_damaged",
        include_str!("starter/10-tool_damaged.sql"),
    ),
    ("10-tool_empty", include_str!("starter/10-tool_empty.sql")),
    (
        "11-undeclared_zone",
        include_str!("starter/11-undeclared_zone.sql"),
    ),
    (
        "12-inventory_notes",
        include_str!("starter/12-inventory_notes.sql"),
    ),
    ("12-trace_gaps", include_str!("starter/12-trace_gaps.sql")),
    (
        "12-web_detections",
        include_str!("starter/12-web_detections.sql"),
    ),
    (
        "13-event_id_map",
        include_str!("starter/13-event_id_map.sql"),
    ),
    (
        "14-timeline_around",
        include_str!("starter/14-timeline_around.sql"),
    ),
    ("15-one_binary", include_str!("starter/15-one_binary.sql")),
    (
        "16-journal_deletions",
        include_str!("starter/16-journal_deletions.sql"),
    ),
    (
        "17-takajo_processes",
        include_str!("starter/17-takajo_processes.sql"),
    ),
    (
        "18-takajo_services",
        include_str!("starter/18-takajo_services.sql"),
    ),
    (
        "19-takajo_successful_logons",
        include_str!("starter/19-takajo_successful_logons.sql"),
    ),
    (
        "20-takajo_failed_logons",
        include_str!("starter/20-takajo_failed_logons.sql"),
    ),
    (
        "21-takajo_target_users",
        include_str!("starter/21-takajo_target_users.sql"),
    ),
    (
        "22-takajo_scheduled_tasks",
        include_str!("starter/22-takajo_scheduled_tasks.sql"),
    ),
    (
        "23-takajo_dns_queries",
        include_str!("starter/23-takajo_dns_queries.sql"),
    ),
    (
        "24-takajo_run_keys",
        include_str!("starter/24-takajo_run_keys.sql"),
    ),
];

/// What a starter file's header says. `starter_header` reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StarterHeader {
    /// `-- title: …`.
    pub title: Option<String>,
    /// `-- check: <id>`: the Needs-attention check the file is.
    pub check: Option<String>,
    /// `-- needs: <relation>[, <relation>]`: the relations it reads.
    pub needs: Vec<String>,
    /// `-- params: [name] …`, the names without their brackets.
    pub params: Vec<String>,
    /// `-- columns: <name>[, <name>]`: a check's result columns, in order.
    pub columns: Vec<String>,
    /// `-- kind: <kind>`: what the file is beyond a query; `stack` for a
    /// ready-made stack.
    pub kind: Option<String>,
    /// The header's other comment lines, joined into one paragraph.
    pub description: String,
}

/// The header of a starter file's text: its leading `--` comment lines, up
/// to the first line that is not one. A line `-- <key>: <value>` with one of
/// the keys `title`, `check`, `needs`, `params`, `columns` or `kind` sets that
/// field; every other comment line is description. Total, and lenient: a
/// text with no header has an empty one.
pub fn starter_header(sql: &str) -> StarterHeader {
    let mut header = StarterHeader::default();
    let mut description: Vec<&str> = Vec::new();
    let list = |value: &str| -> Vec<String> {
        value
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    };
    for line in sql.lines() {
        let Some(comment) = line.trim_start().strip_prefix("--") else {
            break;
        };
        let comment = comment.trim();
        let field = comment
            .split_once(':')
            .map(|(key, value)| (key.trim(), value.trim()));
        match field {
            Some(("title", value)) => header.title = Some(value.to_string()),
            Some(("check", value)) => header.check = Some(value.to_string()),
            Some(("needs", value)) => header.needs = list(value),
            Some(("columns", value)) => header.columns = list(value),
            Some(("kind", value)) => header.kind = Some(value.to_string()),
            Some(("params", value)) => {
                header.params = value
                    .split_whitespace()
                    .map(|p| p.trim_start_matches('[').trim_end_matches(']').to_string())
                    .collect();
            }
            _ if !comment.is_empty() => description.push(comment),
            _ => {}
        }
    }
    header.description = description.join(" ");
    header
}

/// The starter set, in the order the notebook lists it. Read-only for
/// everyone: none has an id, so no notebook call can name one.
pub fn starter() -> Vec<NotebookQuery> {
    FILES
        .iter()
        .map(|&(stem, sql)| {
            let header = starter_header(sql);
            NotebookQuery {
                id: None,
                set: NotebookSet::Starter,
                key: format!("starter:{stem}"),
                title: header.title.unwrap_or_else(|| stem.to_string()),
                sql: sql.to_string(),
                description: header.description,
                params: params_of(sql),
                check: header.check,
                needs: header.needs,
                agent: false,
                created_by: None,
                stack: header.kind.as_deref() == Some("stack"),
            }
        })
        .collect()
}

/// The starter file the manifest-to-tools decoding is read from. The same
/// block is in `10-tool_damaged.sql` and `10-tool_empty.sql`, and a test holds
/// them to each other.
const MANIFEST_TOOLS_FILE: &str = include_str!("starter/09-tool_failed.sql");

/// The manifest-to-tools decoding the manifest checks share (ruling R-5e),
/// from `-- begin shared: manifest tools` to its `-- end` line: a `WITH`
/// whose CTEs are `m` (each loaded run's manifest, `source_id`, `run_id`,
/// `doc`), `h` (one row per host entry, `host_doc`), `t` (one per tool of a
/// host) and `tools` (`source_id`, `run_id`, `host`, `tool`, `error`,
/// `records`, `parsed`, `failed`, `reason_samples`, `damaged`,
/// `damaged_samples`, `detections`,
/// `detections_only`, each entry only until a later run lists the same tool
/// for the same host, a detections-only run replacing only its like). A
/// caller appends its own `SELECT`, so the Overview decodes a manifest
/// exactly as the checks do. `Internal` if the file lost its markers, which
/// a test rules out.
pub(crate) fn manifest_tools() -> Result<&'static str> {
    const BEGIN: &str = "-- begin shared: manifest tools";
    const END: &str = "-- end shared: manifest tools";
    let sql = MANIFEST_TOOLS_FILE;
    let block = sql.find(BEGIN).and_then(|start| {
        let stop = sql[start..].find(END)? + start + END.len();
        sql.get(start..stop)
    });
    block.ok_or_else(|| {
        EngineError::Internal("09-tool_failed.sql has lost its shared manifest block".into())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The block the Overview reads is the one the manifest checks carry,
    /// a whole `WITH` up to its last CTE.
    #[test]
    fn the_manifest_block_is_the_checks_own() {
        let block = manifest_tools().unwrap();
        assert!(block.contains("WITH m AS") && block.trim_end().ends_with("manifest tools"));
        for (stem, sql) in FILES {
            if stem.starts_with("09-") || stem.starts_with("10-") {
                assert!(sql.contains(block), "{stem}");
            }
        }
    }

    /// `FILES` lists exactly the directory's `.sql` files, in name order,
    /// each stem with its own file's text.
    #[test]
    fn the_table_lists_the_directory() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/notebook/starter");
        let mut on_disk: Vec<(String, String)> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "sql"))
            .map(|p| {
                let stem = p.file_stem().unwrap().to_string_lossy().into_owned();
                (stem, std::fs::read_to_string(&p).unwrap())
            })
            .collect();
        on_disk.sort();
        let table: Vec<(String, String)> = FILES
            .iter()
            .map(|(s, t)| (s.to_string(), t.to_string()))
            .collect();
        assert_eq!(table, on_disk);
    }

    #[test]
    fn a_header_is_read() {
        let header = starter_header(
            "-- title: T\n-- check: c\n-- needs: a, b\n-- params: [x] [y]\n\
             -- columns: p, q\n-- One line,\n--\n-- and two.\nSELECT 1 -- title: no",
        );
        assert_eq!(
            header,
            StarterHeader {
                title: Some("T".into()),
                check: Some("c".into()),
                needs: vec!["a".into(), "b".into()],
                params: vec!["x".into(), "y".into()],
                columns: vec!["p".into(), "q".into()],
                kind: None,
                description: "One line, and two.".into(),
            }
        );
        assert_eq!(starter_header("SELECT 1"), StarterHeader::default());
    }
}
