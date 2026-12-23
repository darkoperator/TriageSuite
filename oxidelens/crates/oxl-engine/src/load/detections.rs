//! What the loaded manifests say of IISTriage's detection runs, and the one
//! thing a load does with it.
//!
//! The suite writes no detection file when no rule matched, so a run that
//! found nothing leaves no dataset to supersede an older one with. The
//! newest detection result of a host is the one that counts, whatever it
//! found, so a load gives such a run an empty table for each detection
//! relation (`record_zero_hits`) and supersession, the views and a removal
//! treat it as any other dataset. Such a run may have written no file at
//! all, and is then the one empty run a load accepts (`found_nothing`).
//!
//! The rules are on by default, so the entry of a host without IIS logs
//! carries them too. A run counts for a host only when it read a log there.

use super::stage::source_schema;
use crate::catalog::physical_columns;
use crate::error::Result;
use crate::notebook::manifest_tools;
use crate::record::{host_fold_sql, host_key};
use duckdb::{params, Connection};
use std::collections::{BTreeMap, BTreeSet};
use triage_core::output::duckdb::sql::quote_ident;

/// The relation of each web request a detection rule matched.
pub(crate) const DETECTIONS: &str = "iistriage_detections";
/// The relation of the rules that matched.
pub(crate) const DETECTIONS_SUMMARY: &str = "iistriage_detections_summary";

/// How a host's last detection run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The rules were on and no log was read (`parsed` is 0): nothing was
    /// looked for. Never a host's outcome when any run of it has another.
    NoLogs,
    /// The rules read a log and matched nothing.
    NoHits,
    Hits,
    /// IISTriage failed, by the `tool_failed` check's rule. An entry that
    /// failed before the rules reported has no `detections` to say whether
    /// they were on; it counts, as what the rules would have found is
    /// unknown.
    Failed,
}

/// Each host's last detection outcome, as the manifest that gave it spells
/// the host, sorted: from every run not removed, or `source` alone. A run
/// with the rules off, or that read no log, says nothing of what they would
/// find and leaves the outcome before it standing. Host names are the same
/// when they differ only in ASCII case; of several entries for a host in one
/// run, a failed one decides, then one with hits.
///
/// Read from every entry (`t`), not those the manifest checks still report
/// on (`tools`): they keep a full run's entry beside a later
/// detections-only one, which here replaces it.
pub(crate) fn last_outcomes(
    conn: &Connection,
    source: Option<i64>,
) -> Result<Vec<(String, Outcome)>> {
    let sql = format!(
        "{}\nSELECT source_id, host, hits, failed, parsed FROM ( \
             SELECT source_id, host, \
                    coalesce(json_type(tool_doc, '$.detections') = 'OBJECT', false) AS ran, \
                    coalesce(len(json_keys(tool_doc, '$.detections.hits')), 0) AS hits, \
                    coalesce(TRY_CAST(tool_doc ->> 'parsed' AS BIGINT), 0) AS parsed, \
                    coalesce(tool_doc ->> 'error' IS NOT NULL \
                             OR (TRY_CAST(tool_doc ->> 'failed' AS BIGINT) > 0 \
                                 AND TRY_CAST(tool_doc ->> 'records' AS BIGINT) = 0), \
                             false) AS failed \
             FROM t \
             WHERE lower(tool_doc ->> 'tool') = 'iistriage' AND host IS NOT NULL \
               AND (CAST(? AS BIGINT) IS NULL OR source_id = ?)) \
         WHERE ran OR failed ORDER BY source_id",
        manifest_tools()?
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![source, source], |r| {
        let (hits, failed, parsed): (i64, bool, i64) = (r.get(2)?, r.get(3)?, r.get(4)?);
        let outcome = if failed {
            Outcome::Failed
        } else if parsed <= 0 {
            Outcome::NoLogs
        } else if hits == 0 {
            Outcome::NoHits
        } else {
            Outcome::Hits
        };
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, outcome))
    })?;
    let rank = |o: Outcome| match o {
        Outcome::NoLogs => 0,
        Outcome::NoHits => 1,
        Outcome::Hits => 2,
        Outcome::Failed => 3,
    };
    let mut last: BTreeMap<String, (i64, String, Outcome)> = BTreeMap::new();
    for row in rows {
        let (source, host, outcome) = row?;
        let key = host_key(&host);
        let stands = last.get(&key).is_some_and(|(s, _, o)| {
            outcome == Outcome::NoLogs || (*s == source && rank(*o) >= rank(outcome))
        });
        if !stands {
            last.insert(key, (source, host, outcome));
        }
    }
    Ok(last.into_values().map(|(_, h, o)| (h, o)).collect())
}

/// Whether `source`, a run that wrote no CSV, is a detection result all the
/// same: on some host its rules read a log and matched nothing, and on none
/// did they match, since those rows would be missing.
pub(super) fn found_nothing(conn: &Connection, source: i64) -> Result<bool> {
    let outcomes = last_outcomes(conn, Some(source))?;
    let any = |outcome| outcomes.iter().any(|(_, o)| *o == outcome);
    Ok(any(Outcome::NoHits) && !any(Outcome::Hits))
}

/// Give `new_source` (a run just loaded, inside the load's transaction) an
/// empty dataset of each detection relation for each host its rules matched
/// nothing on, where an older run's detections are in the view: supersession
/// then replaces those. A host with none to replace needs no dataset, and
/// one the run wrote detection files for already has it.
pub(super) fn record_zero_hits(conn: &Connection, new_source: i64) -> Result<()> {
    let quiet: BTreeSet<String> = last_outcomes(conn, Some(new_source))?
        .into_iter()
        .filter(|(_, outcome)| *outcome == Outcome::NoHits)
        .map(|(host, _)| host_key(&host))
        .collect();
    if quiet.is_empty() {
        return Ok(());
    }
    for relation in [DETECTIONS, DETECTIONS_SUMMARY] {
        // The older runs' own spelling of each host, which is what
        // supersession matches on, and a source to take the columns from.
        let older: Vec<(String, i64)> = conn
            .prepare(&format!(
                "SELECT sd.host, max(sd.source_id) FROM ox.source_dataset sd \
                 JOIN ox.source s ON s.id = sd.source_id \
                 WHERE sd.relation = ? AND sd.active AND sd.source_id <> ? \
                   AND s.kind = 'run' AND NOT s.removed AND sd.host IS NOT NULL \
                   AND NOT EXISTS (SELECT 1 FROM ox.source_dataset own \
                                   WHERE own.source_id = ? AND own.relation = sd.relation \
                                     AND {own} = {theirs}) \
                 GROUP BY sd.host ORDER BY sd.host",
                own = host_fold_sql("own.host"),
                theirs = host_fold_sql("sd.host"),
            ))?
            .query_map(params![relation, new_source, new_source], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        for (host, old_source) in older {
            if !quiet.contains(&host_key(&host)) {
                continue;
            }
            empty_table(conn, new_source, old_source, relation)?;
            conn.execute(
                "INSERT INTO ox.source_dataset (source_id, relation, host, rows, active) \
                 VALUES (?, ?, ?, 0, true)",
                params![new_source, relation, host],
            )?;
        }
    }
    Ok(())
}

/// Make `new_source` a table of `relation` with `old_source`'s columns and
/// no row, unless it has one (another of its hosts had hits). A table, not
/// Parquet, whatever the case keeps: there is no file to write.
fn empty_table(conn: &Connection, new_source: i64, old_source: i64, relation: &str) -> Result<()> {
    let schema = source_schema(new_source);
    if !physical_columns(conn, &schema, relation)?.is_empty() {
        return Ok(());
    }
    let old_schema = source_schema(old_source);
    // A Parquet source's view has no `_ox_occ`; a table source must.
    let occ = if physical_columns(conn, &old_schema, relation)?.contains("_ox_occ") {
        ""
    } else {
        ", CAST(1 AS BIGINT) AS _ox_occ"
    };
    conn.execute_batch(&format!(
        "CREATE SCHEMA IF NOT EXISTS {schema}; \
         CREATE TABLE {schema}.{relation} AS SELECT *{occ} FROM {old}.{relation} WHERE false;",
        schema = quote_ident(&schema),
        old = quote_ident(&old_schema),
        relation = quote_ident(relation),
    ))?;
    conn.execute(
        "INSERT INTO ox.source_table \
         (source_id, relation, table_schema, first_row, last_row, rows) \
         VALUES (?, ?, ?, NULL, NULL, 0)",
        params![new_source, relation, schema],
    )?;
    Ok(())
}
