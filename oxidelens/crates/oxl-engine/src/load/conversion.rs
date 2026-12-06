//! Values that failed to convert (`ox.conversion_count`): for each source
//! table, host and typed column, the cells whose typed value is NULL while
//! their text is not empty. That is the test behind the grid's `failed`
//! flag and the `conversion_failed` filter (`failed_sql`), so a count and
//! the rows that filter shows agree.
//!
//! The counts are written in the transaction that changes what they count,
//! one scan per table: a load counts its own tables, and any older table to
//! which the load gave a companion column; declaring a type counts every
//! table that got the new companion; the `3 → 4` upgrade counts every source
//! not removed. Supersession and reinstatement write nothing here: a
//! source's rows for a host count while its dataset for that host is
//! active, which `conversion_counts` reads from `ox.source_dataset`, so the
//! counts are kept per host. Removing a source deletes its rows.

use super::stage::{host_column, source_schema};
use crate::case::{Case, FORMAT_4};
use crate::catalog::{physical_columns, read_columns};
use crate::error::{EngineError, Result};
use crate::filter::failed_sql;
use duckdb::{params, Connection};
use std::collections::BTreeSet;
use triage_core::output::duckdb::sql::quote_ident;

/// The cells of one typed column, over every active dataset, whose text did
/// not convert to the column's type.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct ConversionCount {
    pub relation: String,
    /// The column, as the catalog names it.
    pub column: String,
    /// Always more than 0: a column with none has no entry.
    pub failures: u64,
}

/// Whether `case` keeps conversion counts: format 4 and later. An older case
/// is either opened read-only, and reads as having none, or one of the
/// test-built writable cases of an earlier format, which writes none.
pub(crate) fn keeps_counts(case: &Case) -> bool {
    case.format() >= FORMAT_4
}

/// Every typed column with values that failed to convert, by relation and
/// column, summed over the sources not removed, each for the hosts its
/// dataset is active for (so a superseded run's rows count no more). None
/// on a case opened read-only below format 4, which keeps no counts.
pub fn conversion_counts(case: &Case) -> Result<Vec<ConversionCount>> {
    if !keeps_counts(case) {
        return Ok(Vec::new());
    }
    let rows: Vec<(String, String, i64)> = case
        .conn()
        .prepare(
            "SELECT c.relation, c.\"column\", CAST(sum(c.failures) AS BIGINT) \
             FROM ox.conversion_count c \
             JOIN ox.source s ON s.id = c.source_id AND NOT s.removed \
             JOIN ox.source_dataset d ON d.source_id = c.source_id \
                                     AND d.relation = c.relation \
                                     AND d.host IS NOT DISTINCT FROM c.host \
                                     AND d.active \
             GROUP BY c.relation, c.\"column\" \
             ORDER BY c.relation, c.\"column\"",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<std::result::Result<_, _>>()?;
    rows.into_iter()
        .map(|(relation, column, failures)| {
            // The engine stores only counts above zero, so a sum below zero
            // is a damaged case, reported rather than read as none.
            let failures = u64::try_from(failures).map_err(|_| {
                EngineError::Internal(format!(
                    "ox.conversion_count sums to {failures} for {relation}.{column}; \
                     a count is never below zero"
                ))
            })?;
            Ok(ConversionCount {
                relation,
                column,
                failures,
            })
        })
        .collect()
}

/// Count each of `tables` (`(source id, relation)`), each once, inside the
/// caller's transaction.
pub(crate) fn count_tables(conn: &Connection, tables: &BTreeSet<(i64, String)>) -> Result<()> {
    for (source_id, relation) in tables {
        count_table(conn, *source_id, relation)?;
    }
    Ok(())
}

/// Count every table of every source not removed, for the `3 → 4` upgrade,
/// inside its transaction.
pub(crate) fn count_every_source(conn: &Connection) -> Result<()> {
    let tables: BTreeSet<(i64, String)> = conn
        .prepare(
            "SELECT st.source_id, st.relation FROM ox.source_table st \
             JOIN ox.source s ON s.id = st.source_id WHERE NOT s.removed",
        )?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?;
    count_tables(conn, &tables)
}

/// Delete the counts of `source_id`, which is being removed.
pub(crate) fn forget_source(conn: &Connection, source_id: i64) -> Result<()> {
    conn.execute(
        "DELETE FROM ox.conversion_count WHERE source_id = ?",
        params![source_id],
    )?;
    Ok(())
}

/// Replace the counts of `relation`'s table in `source_id`'s schema with
/// what one scan of it finds: per host, each catalogued typed column whose
/// text and typed columns the table has. Only non-zero counts are kept.
fn count_table(conn: &Connection, source_id: i64, relation: &str) -> Result<()> {
    conn.execute(
        "DELETE FROM ox.conversion_count WHERE source_id = ? AND relation = ?",
        params![source_id, relation],
    )?;
    let schema = source_schema(source_id);
    let present = physical_columns(conn, &schema, relation)?;
    let has = |name: &str| present.contains(&name.to_lowercase());
    let typed: Vec<(String, String)> = read_columns(conn, relation)?
        .into_iter()
        .filter_map(|c| {
            let typed = c.typed_column.filter(|t| has(t))?;
            has(&c.text_column).then(|| {
                let failed = failed_sql(&quote_ident(&c.text_column), &quote_ident(&typed));
                (c.name, format!("count(*) FILTER (WHERE {failed})"))
            })
        })
        .collect();
    if typed.is_empty() {
        return Ok(());
    }
    // A loose file loaded without a host has no host column; its one
    // dataset row has a NULL host, which the counts carry too.
    let host = match host_column(conn, relation)?.filter(|h| has(h)) {
        Some(column) => format!("CAST({} AS VARCHAR)", quote_ident(&column)),
        None => "CAST(NULL AS VARCHAR)".to_string(),
    };
    let sql = format!(
        "SELECT {host} AS ox_host, {} FROM {}.{} GROUP BY ox_host",
        typed
            .iter()
            .map(|(_, count)| count.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        quote_ident(&schema),
        quote_ident(relation)
    );
    let found: Vec<(Option<String>, Vec<i64>)> = conn
        .prepare(&sql)?
        .query_map([], |r| {
            let counts = (1..=typed.len())
                .map(|i| r.get(i))
                .collect::<std::result::Result<_, _>>()?;
            Ok((r.get(0)?, counts))
        })?
        .collect::<std::result::Result<_, _>>()?;
    let mut insert = conn.prepare(
        "INSERT INTO ox.conversion_count (source_id, relation, host, \"column\", failures) \
         VALUES (?, ?, ?, ?, ?)",
    )?;
    for (host, counts) in &found {
        for ((column, _), failures) in typed.iter().zip(counts) {
            if *failures > 0 {
                insert.execute(params![source_id, relation, host, column, failures])?;
            }
        }
    }
    Ok(())
}
