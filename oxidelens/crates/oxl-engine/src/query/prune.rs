//! The columns a find need not search because none of their cells can hold
//! the value. Two rules, each exact, so a pruned column would have had no
//! hit:
//!
//! - **Typed:** a typed column's text, where every value of it converted,
//!   is text `TRY_CAST` took, and so holds only characters of
//!   `accepted_chars` (a superset of what the cast takes, pinned by a
//!   test that feeds characters through DuckDB). A needle with a character
//!   outside that set, in either case (the comparison is case-blind),
//!   cannot be in it. Only a column with no failed conversion among the
//!   relation's active sources qualifies: a text that failed can hold
//!   anything. A case that keeps no counts (before format 4), or a source
//!   holding the text without its typed value (so never counted), prunes
//!   nothing this way.
//! - **All-NULL:** when every active source of the relation is Parquet and
//!   every row group of every one of their files records the column's text
//!   as NULL in every row (a file without the column counts as NULL), the
//!   column holds nothing. Read with one `parquet_metadata` per relation (the
//!   case-wide facts are read once per find, `Pruner::read`); a
//!   missing null count, a table-backed source or a failed read prunes
//!   nothing.

use super::find::FindMode;
use crate::catalog::ColumnInfo;
use crate::error::Result;
use crate::load::parquet::{has_storage, recorded_data_dir, view_path};
use duckdb::Connection;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use triage_core::output::duckdb::sql::quote_literal;
use triage_core::output::duckdb::types::SqlType;

/// What pruning needs to know of the case, read once per find in a few
/// statements whatever the number of relations; only an all-Parquet
/// relation costs one more (its `parquet_metadata`).
pub(super) struct Pruner {
    /// Whether the case keeps conversion counts (format 4 and later).
    counts_kept: bool,
    /// Per relation, the columns with failed conversions among its active
    /// sources.
    failing: BTreeMap<String, BTreeSet<String>>,
    /// Per relation, each active source's physical columns, lowercased.
    held: BTreeMap<String, BTreeMap<i64, BTreeSet<String>>>,
    /// Per relation whose active sources are all Parquet, their files.
    parquet_files: BTreeMap<String, Vec<String>>,
    /// The folder the views read the files from; `None` without Parquet.
    folder: Option<PathBuf>,
}

/// The rows of `sql` (no parameters) as `(relation, value)` pairs.
fn pairs<T: duckdb::types::FromSql>(conn: &Connection, sql: &str) -> Result<Vec<(String, T)>> {
    Ok(conn
        .prepare(sql)?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<std::result::Result<_, _>>()?)
}

/// The join and condition naming the active source tables `st`: a source
/// not removed, with an active dataset of the relation.
const ACTIVE_TABLES: &str = "FROM ox.source_table st \
     JOIN ox.source s ON s.id = st.source_id AND NOT s.removed \
     WHERE EXISTS (SELECT 1 FROM ox.source_dataset sd \
                   WHERE sd.source_id = st.source_id AND sd.relation = st.relation \
                     AND sd.active)";

impl Pruner {
    pub(super) fn read(conn: &Connection) -> Result<Pruner> {
        let counts_kept = keeps_counts(conn)?;
        let mut failing: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        if counts_kept {
            for (relation, column) in pairs::<String>(
                conn,
                "SELECT DISTINCT c.relation, c.\"column\" FROM ox.conversion_count c \
                 JOIN ox.source s ON s.id = c.source_id AND NOT s.removed \
                 JOIN ox.source_dataset d ON d.source_id = c.source_id \
                                         AND d.relation = c.relation \
                                         AND d.host IS NOT DISTINCT FROM c.host \
                                         AND d.active \
                 WHERE c.failures > 0",
            )? {
                failing.entry(relation).or_default().insert(column);
            }
        }
        let mut held: BTreeMap<String, BTreeMap<i64, BTreeSet<String>>> = BTreeMap::new();
        let columns: Vec<(String, i64, String)> = conn
            .prepare(&format!(
                "SELECT st.relation, st.source_id, lower(c.column_name) \
                 FROM (SELECT st.* {ACTIVE_TABLES}) st \
                 JOIN duckdb_columns() c \
                   ON c.database_name = current_database() \
                  AND c.schema_name = st.table_schema AND c.table_name = st.relation"
            ))?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<std::result::Result<_, _>>()?;
        for (relation, source, column) in columns {
            held.entry(relation)
                .or_default()
                .entry(source)
                .or_default()
                .insert(column);
        }
        let mut parquet_files: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut folder = None;
        if has_storage(conn)? {
            let all_parquet: BTreeSet<String> = pairs::<bool>(
                conn,
                &format!(
                    "SELECT st.relation, bool_and(st.storage = 'parquet') {ACTIVE_TABLES} \
                     GROUP BY st.relation"
                ),
            )?
            .into_iter()
            .filter_map(|(relation, all)| all.then_some(relation))
            .collect();
            // Every file of every active source, superseded hosts' too:
            // more rows than the view holds can only prune less.
            for (relation, file) in pairs::<String>(
                conn,
                "SELECT f.relation, f.file FROM ox.source_file f \
                 JOIN ox.source s ON s.id = f.source_id AND NOT s.removed \
                 WHERE EXISTS (SELECT 1 FROM ox.source_dataset sd \
                               WHERE sd.source_id = f.source_id AND sd.relation = f.relation \
                                 AND sd.active) \
                 ORDER BY f.relation, f.source_id, f.file",
            )? {
                if all_parquet.contains(&relation) {
                    parquet_files.entry(relation).or_default().push(file);
                }
            }
            if !parquet_files.is_empty() {
                folder = Some(recorded_data_dir(conn)?);
            }
        }
        Ok(Pruner {
            counts_kept,
            failing,
            held,
            parquet_files,
            folder,
        })
    }

    /// The columns of `columns` (the searched columns of `relation`, in
    /// order) that could hold `needle` as a find in `mode` tests it: the
    /// rest are left out, in order. `needle` is what every match contains
    /// literally: the value, or for `Subnet24` its /24 prefix and a dot.
    pub(super) fn searchable(
        &self,
        conn: &Connection,
        relation: &str,
        columns: Vec<ColumnInfo>,
        needle: &str,
        mode: FindMode,
    ) -> Result<Vec<ColumnInfo>> {
        let case_blind = match mode {
            FindMode::Exact | FindMode::Contains => true,
            FindMode::Subnet24 => false,
        };
        let impossible = self.typed_impossible(relation, &columns, needle, case_blind);
        let null = self.all_null(conn, relation, &columns);
        Ok(columns
            .into_iter()
            .filter(|c| {
                !impossible.contains(&c.name) && !null.contains(&c.text_column.to_lowercase())
            })
            .collect())
    }

    /// The names of the typed columns of `columns` that cannot hold
    /// `needle` (the module's typed rule).
    fn typed_impossible(
        &self,
        relation: &str,
        columns: &[ColumnInfo],
        needle: &str,
        case_blind: bool,
    ) -> BTreeSet<String> {
        if !self.counts_kept {
            return BTreeSet::new();
        }
        let no_failing = BTreeSet::new();
        let failing = self.failing.get(relation).unwrap_or(&no_failing);
        let no_sources = BTreeMap::new();
        let held = self.held.get(relation).unwrap_or(&no_sources);
        columns
            .iter()
            .filter(|c| {
                let (Some(t), Some(typed)) = (c.sql_type, &c.typed_column) else {
                    return false;
                };
                let accepted = accepted_chars(t);
                // A source with the text but not the typed value was never
                // counted for this column.
                let (text, typed) = (c.text_column.to_lowercase(), typed.to_lowercase());
                let counted = held
                    .values()
                    .all(|cols| !cols.contains(&text) || cols.contains(&typed));
                counted
                    && !failing.contains(&c.name)
                    && needle.chars().any(|ch| !can_hold(accepted, ch, case_blind))
            })
            .map(|c| c.name.clone())
            .collect()
    }

    /// The text columns (lowercased) of `columns` that are NULL in every
    /// row of `relation` (the module's all-NULL rule). A file that does
    /// not read prunes nothing: that is the search's to report.
    fn all_null(
        &self,
        conn: &Connection,
        relation: &str,
        columns: &[ColumnInfo],
    ) -> BTreeSet<String> {
        let (Some(files), Some(folder)) = (self.parquet_files.get(relation), &self.folder) else {
            return BTreeSet::new();
        };
        if columns.is_empty() {
            return BTreeSet::new();
        }
        let list: Vec<String> = files
            .iter()
            .map(|f| quote_literal(&view_path(&folder.join(f))))
            .collect();
        // Per column: whether any row group holds a non-NULL value of it,
        // or does not say. A column no file has is in none of these rows.
        let sql = format!(
            "SELECT lower(path_in_schema), \
                    bool_or(stats_null_count IS NULL \
                            OR stats_null_count <> row_group_num_rows \
                            OR num_values <> row_group_num_rows) \
             FROM parquet_metadata([{}]) GROUP BY 1",
            list.join(", ")
        );
        let Ok(held) = pairs::<bool>(conn, &sql) else {
            return BTreeSet::new();
        };
        let held: BTreeMap<String, bool> = held.into_iter().collect();
        columns
            .iter()
            .map(|c| c.text_column.to_lowercase())
            .filter(|text| !held.get(text).copied().unwrap_or(false))
            .collect()
    }
}

/// A superset of the characters `TRY_CAST(text AS t)` accepts anywhere in a
/// text it converts, closed under ASCII case. Beyond what DuckDB was seen
/// to accept, it keeps every whitespace character and a margin of letters
/// (`a d g m` for a timestamp, `o` for an integer), since losing a hit
/// outweighs searching one column more.
pub(crate) fn accepted_chars(t: SqlType) -> fn(char) -> bool {
    match t {
        // Digits, separators, a zone offset or `UTC`, `T`/`Z`, `(BC)`,
        // `infinity`/`inf`, `epoch`.
        SqlType::Timestamp => |ch| {
            ch.is_whitespace()
                || ch.is_ascii_digit()
                || "-+.:/\\_,()".contains(ch)
                || (ch.is_ascii_alphabetic()
                    && "abcdefghimnoptuyz".contains(ch.to_ascii_lowercase()))
        },
        // Signs, `_` separators, decimals and exponents, `0x`/`0b` forms.
        SqlType::BigInt | SqlType::UBigInt => |ch| {
            ch.is_whitespace()
                || ch.is_ascii_digit()
                || "+-._".contains(ch)
                || (ch.is_ascii_alphabetic() && "abcdefox".contains(ch.to_ascii_lowercase()))
        },
        // `true`/`false`/`t`/`f`/`yes`/`no`/`y`/`n`/`1`/`0`.
        SqlType::Boolean => |ch| {
            ch.is_whitespace()
                || ch.is_ascii_digit()
                || (ch.is_ascii_alphabetic() && "aeflnorstuy".contains(ch.to_ascii_lowercase()))
        },
    }
}

/// `accepted_chars`, for the test that runs it against DuckDB's casts.
/// Built only with `test-support`.
#[cfg(feature = "test-support")]
pub fn find_accepted_chars(t: SqlType) -> fn(char) -> bool {
    accepted_chars(t)
}

/// Whether `ch` of a needle can be in a text of characters `accepted`
/// takes: itself, or (`case_blind`) its lower or upper case, is. A
/// character outside ASCII always can: DuckDB's case folding, which `ILIKE`
/// compares by, turns some into ASCII letters that Rust's case mapping
/// does not (`İ` folds to `i`, where Rust lowers it to `i` and a combining
/// dot; `ı`, `ſ` and the Kelvin sign `K` fold too), and the accepted sets
/// hold only ASCII and whitespace.
fn can_hold(accepted: fn(char) -> bool, ch: char, case_blind: bool) -> bool {
    !ch.is_ascii()
        || accepted(ch)
        || (case_blind && (accepted(ch.to_ascii_lowercase()) || accepted(ch.to_ascii_uppercase())))
}

/// Whether the case keeps conversion counts (format 4 and later), read
/// from its `ox.meta`.
fn keeps_counts(conn: &Connection) -> Result<bool> {
    let format: Option<String> = conn
        .prepare("SELECT value FROM ox.meta WHERE key = 'format'")?
        .query_map([], |r| r.get(0))?
        .next()
        .transpose()?;
    Ok(format
        .and_then(|f| f.parse::<u32>().ok())
        .is_some_and(|f| f >= crate::case::FORMAT_4))
}
