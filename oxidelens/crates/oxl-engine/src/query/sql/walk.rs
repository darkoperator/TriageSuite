//! Layers 1 and 2, shared by both paths: the parse that admits exactly one
//! SELECT, the walk of its parse tree, and the check that every qualified
//! table name is a relation the instance has. The module doc of `sql` says
//! what each refuses and why.

use crate::error::{EngineError, Result};
use duckdb::{params, Connection};
use serde_json::Value;
use std::collections::HashSet;

/// The alias the locked path attaches the case under.
pub(super) const CASE_ALIAS: &str = "ox_case";

/// The only table functions a query may use in a FROM position (ruling
/// R17): each computes rows from its arguments alone. The module doc says
/// why each is safe.
pub(super) const ALLOWED_TABLE_FUNCTIONS: [&str; 3] = ["range", "generate_series", "unnest"];

/// The catalogs a table reference may name. The module doc says why.
const ALLOWED_CATALOGS: [&str; 3] = [CASE_ALIAS, "system", "temp"];

/// The schemas a table reference may name, besides `src_<digits>`. The
/// module doc says why.
const ALLOWED_SCHEMAS: [&str; 4] = ["main", "ox", "information_schema", "pg_catalog"];

/// Name prefixes no call may have, in any position: file readers and the
/// pointer-taking Arrow scans.
const REFUSED_PREFIXES: [&str; 3] = ["read_", "parquet_", "arrow_scan"];

/// Functions no call may name, in any position, besides `REFUSED_PREFIXES`:
/// they read files, the environment or the instance's settings, secrets or
/// extensions, run a statement hidden in a value, touch a sequence, or
/// change the instance's state. A table function is already refused by the
/// allowlist; these are refused by name as well so that a scalar of the
/// same name, now or after an upgrade, is refused too.
const REFUSED_FUNCTIONS: [&str; 33] = [
    "nextval",
    "currval",
    "getenv",
    "current_setting",
    "glob",
    "sniff_csv",
    "query",
    "query_table",
    "json_execute_serialized_sql",
    "enable_logging",
    "disable_logging",
    "truncate_duckdb_logs",
    "write_log",
    "enable_profiling",
    "disable_profiling",
    "checkpoint",
    "force_checkpoint",
    "duckdb_settings",
    "duckdb_secrets",
    "duckdb_extensions",
    // DuckDB 2.0: change the instance's parser and its external resources,
    // or list where extensions come from.
    "duckdb_extension_repositories",
    "add_grammar_extension",
    "remove_grammar_extension",
    "register_external_resource",
    "register_external_resource_type",
    "create_external_resource",
    "deregister_external_resource",
    "destroy_external_resource",
    // DuckDB 2.0: the instance's log, which can hold other connections'
    // queries and the paths they read, and its external resources.
    "duckdb_logs",
    "duckdb_logs_parsed",
    "duckdb_log_contexts",
    "duckdb_external_resources",
    "duckdb_external_resource_types",
];

/// Relations no query may name, under any qualifier or none: DuckDB's own
/// views over what `REFUSED_FUNCTIONS` refuses, since the walk does not
/// read a view's body. `pg_settings` is `pg_catalog`'s view of
/// `duckdb_settings()`: every setting of the instance, paths under the OS
/// user's profile among them. `duckdb_logs` is the view of `duckdb_logs()`:
/// the instance's log. `every_builtin_view_over_a_refused_function_is_refused`
/// finds every such view of the pinned DuckDB.
const REFUSED_RELATIONS: [&str; 2] = ["pg_settings", "duckdb_logs"];

/// DuckDB's `query_location` of a node it has no position for.
const NO_LOCATION: u64 = u64::MAX;

/// A query the gate admitted.
#[derive(Debug)]
pub(super) struct Admitted {
    /// DuckDB's re-rendering of the one parsed SELECT: what runs.
    pub select: String,
    /// Every table reference with a catalog or schema qualifier, as
    /// written (catalog, schema, table; an absent part is empty). Each must
    /// be a relation of the instance it runs on (`check_catalogued`).
    pub qualified: Vec<[String; 3]>,
}

/// Why the gate refused a query, and where in its text when DuckDB says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Refusal {
    pub message: String,
    /// A character offset into the caller's SQL.
    pub position: Option<u32>,
}

/// The one SELECT in `sql`, as DuckDB re-renders it; `Invalid` for anything
/// else. Runs on its own in-memory instance with nothing attached.
pub(super) fn the_select(sql: &str) -> Result<Admitted> {
    admit(sql)?.map_err(|r| EngineError::Invalid(r.message))
}

/// Layers 1 and 2 over `sql`: what was admitted, or why not. `Err` only for
/// a fault of the parser itself.
pub(super) fn admit(sql: &str) -> Result<std::result::Result<Admitted, Refusal>> {
    let parser = Connection::open_in_memory()?;
    let parsed: String =
        parser.query_row("SELECT json_serialize_sql(?::VARCHAR)", params![sql], |r| {
            r.get(0)
        })?;
    let v: Value = serde_json::from_str(&parsed).map_err(|e| {
        EngineError::Internal(format!("the query parser returned invalid JSON: {e}"))
    })?;
    if v["error"] != Value::Bool(false) {
        // DuckDB gives a parse error's position in characters, as text.
        let position = v["position"].as_str().and_then(|p| p.parse::<u32>().ok());
        return Ok(Err(Refusal {
            message: format!(
                "a query is one SELECT statement: {}",
                v["error_message"].as_str().unwrap_or("not a SELECT")
            ),
            position,
        }));
    }
    let n = v["statements"].as_array().map_or(0, Vec::len);
    if n != 1 {
        return Ok(Err(Refusal {
            message: format!("a query is exactly one SELECT statement, not {n}"),
            position: None,
        }));
    }
    let statement = &v["statements"][0];
    if let Some((message, at)) = reaches_outside(statement) {
        return Ok(Err(Refusal {
            message,
            position: at.and_then(|byte| char_offset(sql, byte)),
        }));
    }
    let mut qualified = Vec::new();
    qualified_tables(statement, &mut qualified);
    let one = serde_json::json!({ "error": false, "statements": [statement.clone()] });
    let select = parser.query_row(
        "SELECT json_deserialize_sql(?::JSON)",
        params![one.to_string()],
        |r| r.get(0),
    )?;
    Ok(Ok(Admitted { select, qualified }))
}

/// The character offset of byte `byte` of `sql` (a node's
/// `query_location`, which DuckDB counts in bytes), if it is one.
fn char_offset(sql: &str, byte: u64) -> Option<u32> {
    let byte = usize::try_from(byte).ok()?;
    let before = sql.get(..byte)?;
    u32::try_from(before.chars().count()).ok()
}

/// The `query_location` of the node `fields`, when DuckDB gave it one.
fn location(fields: &serde_json::Map<String, Value>) -> Option<u64> {
    fields
        .get("query_location")
        .and_then(Value::as_u64)
        .filter(|&at| at != NO_LOCATION)
}

/// Why the parsed statement `node` would reach outside the case, if it
/// would, and where: the first table function it uses that is not allowed,
/// the first call it makes to a refused name (both in any case and under
/// any schema), or the first table it names that is not the case's own.
fn reaches_outside(node: &Value) -> Option<(String, Option<u64>)> {
    match node {
        Value::Object(fields) => {
            let refuse = |why: String| Some((why, location(fields)));
            if let Some(Value::String(name)) = fields.get("function_name") {
                if is_refused_call(name) {
                    return refuse(format!(
                        "a query may not call {}: it reaches outside the case",
                        name.to_ascii_lowercase()
                    ));
                }
            }
            // A parameter (`?`, `$1`) has no value to take here, and
            // DuckDB would answer with a wrong-parameter-count fault
            // instead of the caller's mistake.
            if fields.get("class").and_then(Value::as_str) == Some("PARAMETER") {
                return refuse(
                    "a query takes no parameters (? or $1): write the value into the SQL"
                        .to_string(),
                );
            }
            match fields.get("type").and_then(Value::as_str) {
                Some("TABLE_FUNCTION") => {
                    // Fail closed on a table function whose name the parse
                    // does not spell out where it is expected.
                    let name = fields
                        .get("function")
                        .and_then(|f| f.get("function_name"))
                        .and_then(Value::as_str);
                    match name {
                        Some(name) if is_allowed_table_function(name) => {}
                        Some(name) => {
                            return refuse(format!(
                                "a query may not read from the table function {}; \
                                 only {} are allowed",
                                name.to_ascii_lowercase(),
                                ALLOWED_TABLE_FUNCTIONS.join(", ")
                            ))
                        }
                        None => return refuse("a query may not use that table function".into()),
                    }
                }
                Some("BASE_TABLE") => {
                    let table = fields.get("table_name").and_then(Value::as_str);
                    if let Some(table) = table.filter(|t| is_refused_relation(t)) {
                        return refuse(format!(
                            "a query may not read {}: it reaches outside the case",
                            table.to_ascii_lowercase()
                        ));
                    }
                    if let Some(why) = foreign_table(fields, "table_name") {
                        return refuse(why);
                    }
                }
                // `SHOW TABLES FROM x`, `DESCRIBE`: its own catalog and
                // schema name what it lists, and an instance can hold more
                // than the case.
                Some("SHOW_REF") => {
                    if let Some(why) = foreign_table(fields, "") {
                        return refuse(why);
                    }
                }
                _ => {}
            }
            fields.values().find_map(reaches_outside)
        }
        Value::Array(items) => items.iter().find_map(reaches_outside),
        _ => None,
    }
}

/// Every table reference under `node` with a catalog or schema qualifier,
/// into `out`.
fn qualified_tables(node: &Value, out: &mut Vec<[String; 3]>) {
    match node {
        Value::Object(fields) => {
            if fields.get("type").and_then(Value::as_str) == Some("BASE_TABLE") {
                let part = |key: &str| {
                    fields
                        .get(key)
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string()
                };
                let name = [
                    part("catalog_name"),
                    part("schema_name"),
                    part("table_name"),
                ];
                if !(name[0].is_empty() && name[1].is_empty()) && !out.contains(&name) {
                    out.push(name);
                }
            }
            fields.values().for_each(|v| qualified_tables(v, out));
        }
        Value::Array(items) => items.iter().for_each(|v| qualified_tables(v, out)),
        _ => {}
    }
}

/// Why the table reference `fields` is not one of the case's own, if it is
/// not: a part with a path character, or a catalog or schema qualifier
/// outside `ALLOWED_CATALOGS` and `ALLOWED_SCHEMAS`. DuckDB builds a
/// replacement-scan path from the whole qualified name (`one.duckdb`,
/// `"C:\dir\one"."duckdb"`), so every part is checked. A two-part name is
/// `schema.table` or `catalog.table` to the binder, so its qualifier may be
/// either. `table_key` names the table's field, empty for a node that has
/// none (a `SHOW_REF` names what it lists by catalog and schema).
fn foreign_table(fields: &serde_json::Map<String, Value>, table_key: &str) -> Option<String> {
    let part = |key: &str| fields.get(key).and_then(Value::as_str).unwrap_or_default();
    let (catalog, schema) = (part("catalog_name"), part("schema_name"));
    let table = if table_key.is_empty() {
        ""
    } else {
        part(table_key)
    };
    let shown = shown([catalog, schema, table]);
    let refuse = |why: &str| Some(format!("a query may not name the table {shown:?}: {why}"));
    if [catalog, schema, table]
        .iter()
        .any(|p| p.contains(['.', '/', '\\', ':']))
    {
        return refuse("a name with a path character reads a file");
    }
    if !catalog.is_empty() && !is_allowed_catalog(catalog) {
        return refuse("only the case's own catalog may be named");
    }
    if !schema.is_empty() && !is_allowed_schema(schema) && !is_allowed_catalog(schema) {
        return refuse("only the case's own schemas may be named");
    }
    None
}

/// The parts of a table name that are there, joined by dots.
fn shown(parts: [&str; 3]) -> String {
    parts
        .iter()
        .filter(|p| !p.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(".")
}

/// Refuse a qualified table name (from `Admitted::qualified`) that is not a
/// table or view of the instance `conn` belongs to, as that connection sees
/// it. DuckDB answers a name it cannot find with a replacement scan of the
/// file the whole name spells (`main.csv` is `./main.csv`), which the app's
/// instance, with external access on, would read; so a name is looked up
/// here and refused when it is not a relation, rather than left to the
/// binder. A two-part name resolves as `schema.table` in the default
/// database, `system` or `temp`, or as `catalog.table` in that catalog's
/// `main`, as DuckDB's binder resolves it.
pub(super) fn check_catalogued(conn: &Connection, qualified: &[[String; 3]]) -> Result<()> {
    if qualified.is_empty() {
        return Ok(());
    }
    let current: String = conn.query_row("SELECT current_database()", [], |r| r.get(0))?;
    let current = current.to_lowercase();
    let mut known: HashSet<(String, String, String)> = HashSet::new();
    let mut stmt = conn.prepare(
        "SELECT database_name, schema_name, table_name FROM duckdb_tables() \
         UNION ALL SELECT database_name, schema_name, view_name FROM duckdb_views()",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let (c, s, t): (String, String, String) = (r.get(0)?, r.get(1)?, r.get(2)?);
        known.insert((c.to_lowercase(), s.to_lowercase(), t.to_lowercase()));
    }
    let has =
        |c: &str, s: &str, t: &str| known.contains(&(c.to_string(), s.to_string(), t.to_string()));
    for name in qualified {
        let [c, s, t] = [0, 1, 2].map(|i| name[i].to_lowercase());
        let found = if c.is_empty() {
            [current.as_str(), "system", "temp"]
                .iter()
                .any(|db| has(db, &s, &t))
                || has(&s, "main", &t)
        } else {
            has(&c, &s, &t)
        };
        if !found {
            let mut why = format!(
                "a query may not name the table {:?}: it is not a relation of the case, and \
                 DuckDB would read a file of that name instead",
                shown([&name[0], &name[1], &name[2]])
            );
            if name.iter().any(|p| p.eq_ignore_ascii_case(CASE_ALIAS)) {
                why.push_str(&format!(
                    " ({CASE_ALIAS} names the case only on the command line's path; in the app \
                     the case is the default database, so leave {CASE_ALIAS} out)"
                ));
            }
            return Err(EngineError::Invalid(why));
        }
    }
    Ok(())
}

/// `name` (any case) is a catalog a query may name.
fn is_allowed_catalog(name: &str) -> bool {
    ALLOWED_CATALOGS
        .iter()
        .any(|c| c.eq_ignore_ascii_case(name))
}

/// `name` (any case) is a schema a query may name: one of
/// `ALLOWED_SCHEMAS`, or `src_` followed by digits only.
fn is_allowed_schema(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ALLOWED_SCHEMAS.contains(&lower.as_str())
        || lower
            .strip_prefix("src_")
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// `name` (any case) is on `ALLOWED_TABLE_FUNCTIONS`.
pub(super) fn is_allowed_table_function(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ALLOWED_TABLE_FUNCTIONS.contains(&name.as_str())
}

/// `name` (any case) is refused wherever it is called.
fn is_refused_call(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    REFUSED_PREFIXES
        .iter()
        .any(|prefix| name.starts_with(prefix))
        || REFUSED_FUNCTIONS.contains(&name.as_str())
}

/// `name` (any case) is on `REFUSED_RELATIONS`.
fn is_refused_relation(name: &str) -> bool {
    REFUSED_RELATIONS
        .iter()
        .any(|r| r.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use triage_core::output::duckdb::sql::quote_ident;

    /// Every table function and table macro the pinned DuckDB has, as
    /// `duckdb_functions()` lists them. An upgrade that adds or removes one
    /// fails `every_table_function_is_classified` until this list, and the
    /// allowlist if the new one computes from its arguments alone, are
    /// brought up to date.
    const KNOWN_TABLE_FUNCTIONS: &[&str] = &[
        "add_grammar_extension",
        "arrow_scan",
        "arrow_scan_dumb",
        "checkpoint",
        "create_external_resource",
        "deregister_external_resource",
        "destroy_external_resource",
        "disable_logging",
        "disable_profiling",
        "duckdb_approx_database_count",
        "duckdb_available_metrics",
        "duckdb_columns",
        "duckdb_connection_count",
        "duckdb_constraints",
        "duckdb_coordinate_systems",
        "duckdb_databases",
        "duckdb_dependencies",
        "duckdb_dialects",
        "duckdb_eviction_queues",
        "duckdb_extension_repositories",
        "duckdb_extensions",
        "duckdb_external_file_cache",
        "duckdb_external_resource_types",
        "duckdb_external_resources",
        "duckdb_functions",
        "duckdb_grammar_extensions",
        "duckdb_indexes",
        "duckdb_keywords",
        "duckdb_live_query_metrics",
        "duckdb_log_contexts",
        "duckdb_logs",
        "duckdb_logs_parsed",
        "duckdb_memory",
        "duckdb_optimizers",
        "duckdb_prepared_statements",
        "duckdb_profiling_settings",
        "duckdb_schemas",
        "duckdb_secret_type_parameters",
        "duckdb_secret_types",
        "duckdb_secrets",
        "duckdb_sequences",
        "duckdb_settings",
        "duckdb_table_sample",
        "duckdb_tables",
        "duckdb_temporary_files",
        "duckdb_triggers",
        "duckdb_types",
        "duckdb_variables",
        "duckdb_views",
        "enable_logging",
        "enable_profiling",
        "force_checkpoint",
        "generate_series",
        "glob",
        "histogram",
        "histogram_values",
        "icu_calendar_names",
        "json_each",
        "json_execute_serialized_sql",
        "json_tree",
        "parquet_bloom_probe",
        "parquet_file_metadata",
        "parquet_full_metadata",
        "parquet_kv_metadata",
        "parquet_metadata",
        "parquet_page_index",
        "parquet_scan",
        "parquet_schema",
        "pg_timezone_names",
        "pragma_collations",
        "pragma_database_size",
        "pragma_metadata_info",
        "pragma_platform",
        "pragma_show",
        "pragma_storage_info",
        "pragma_table_info",
        "pragma_user_agent",
        "pragma_version",
        "query",
        "query_table",
        "range",
        "read_blob",
        "read_csv",
        "read_csv_auto",
        "read_duckdb",
        "read_json",
        "read_json_auto",
        "read_json_objects",
        "read_json_objects_auto",
        "read_ndjson",
        "read_ndjson_auto",
        "read_ndjson_objects",
        "read_parquet",
        "read_single_csv_file",
        "read_single_json_file",
        "read_single_parquet_file",
        "read_text",
        "register_external_resource",
        "register_external_resource_type",
        "remove_grammar_extension",
        "repeat",
        "repeat_row",
        "seq_scan",
        "sniff_csv",
        "summary",
        "test_all_types",
        "test_vector_types",
        "truncate_duckdb_logs",
        "unnest",
        "which_secret",
    ];

    #[test]
    fn every_table_function_is_classified() {
        let conn = Connection::open_in_memory().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT DISTINCT function_name FROM duckdb_functions() \
                 WHERE function_type IN ('table', 'table_macro') ORDER BY 1",
            )
            .unwrap();
        let present: Vec<String> = stmt
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(
            present, KNOWN_TABLE_FUNCTIONS,
            "the pinned DuckDB's table functions changed: classify the difference"
        );
        // Through the gate itself, not its helpers: the parser does not
        // check arity, so an empty argument list stands for any call.
        for name in &present {
            let sql = format!("SELECT * FROM {}()", quote_ident(name));
            let outcome = the_select(&sql);
            if is_allowed_table_function(name) {
                outcome.unwrap_or_else(|e| panic!("{sql}: {e}"));
            } else {
                assert_eq!(
                    outcome.map_err(|e| e.code()).err(),
                    Some("invalid"),
                    "{sql}"
                );
            }
        }
    }

    /// The allowlist gates FROM positions, so every name on it must be a
    /// table function (or table macro) of the pinned DuckDB. A name that is
    /// not one, `generate_subscripts` was, allows nothing and misleads.
    #[test]
    fn allowlist_names_are_table_functions() {
        let conn = Connection::open_in_memory().unwrap();
        for name in ALLOWED_TABLE_FUNCTIONS {
            let kinds: i64 = conn
                .query_row(
                    "SELECT count(*) FROM duckdb_functions() \
                     WHERE function_name = ? AND function_type IN ('table', 'table_macro')",
                    [name],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(
                kinds > 0,
                "{name} is on the allowlist but is not a table function"
            );
        }
        assert!(!ALLOWED_TABLE_FUNCTIONS.contains(&"generate_subscripts"));
        assert!(the_select("select * from generate_subscripts([1], 1)").is_err());
    }

    /// Every refused scalar name is a function the pinned DuckDB has, so
    /// that the list is not refusing names that mean nothing. `getenv` is
    /// the exception: DuckDB's own shell registers it, this build does not,
    /// and a build that links the shell's functions would have it.
    #[test]
    fn refused_names_are_functions() {
        let conn = Connection::open_in_memory().unwrap();
        for name in REFUSED_FUNCTIONS {
            let n: i64 = conn
                .query_row(
                    "SELECT count(*) FROM duckdb_functions() WHERE function_name = ?",
                    [name],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n > 0, name != "getenv", "{name}");
        }
    }

    /// Every refused relation is a view the pinned DuckDB has, so the list
    /// is not refusing names that mean nothing.
    #[test]
    fn refused_relations_are_views() {
        let conn = Connection::open_in_memory().unwrap();
        for name in REFUSED_RELATIONS {
            let n: i64 = conn
                .query_row(
                    "SELECT count(*) FROM duckdb_views() WHERE view_name = ?",
                    [name],
                    |r| r.get(0),
                )
                .unwrap();
            assert!(n > 0, "{name}");
        }
    }

    /// DuckDB's built-in views the walk lets a query name although their
    /// bodies call a refused function, each with why that is safe.
    const ALLOWED_REFUSED_BODIES: &[(&str, &str)] = &[];

    /// The calls `sql` makes: every identifier (lower-cased, any qualifier
    /// apart) followed by `(`.
    fn calls_in(sql: &str) -> Vec<String> {
        let lower = sql.to_ascii_lowercase();
        let b = lower.as_bytes();
        let word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if word(b[i]) && (i == 0 || !word(b[i - 1])) {
                let start = i;
                while i < b.len() && word(b[i]) {
                    i += 1;
                }
                let mut j = i;
                while j < b.len() && b[j].is_ascii_whitespace() {
                    j += 1;
                }
                if b.get(j) == Some(&b'(') {
                    out.push(lower[start..i].to_string());
                }
            } else {
                i += 1;
            }
        }
        out
    }

    /// The identifiers `sql` names, lower-cased.
    fn words_in(sql: &str) -> HashSet<String> {
        sql.to_ascii_lowercase()
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|w| !w.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// The walk checks the parse tree, not the bodies of the views a query
    /// names, so a built-in view over a refused function would get past
    /// it. Every internal view of the bundled DuckDB (`main`,
    /// `information_schema` and `pg_catalog` alike) whose body calls a
    /// refused name, or names a view that does, must be refused by name
    /// (`REFUSED_RELATIONS`) or allowed with a reason. On 1.5.6
    /// `duckdb_logs` was already such a view, refused nowhere.
    #[test]
    fn every_builtin_view_over_a_refused_function_is_refused() {
        let conn = Connection::open_in_memory().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT schema_name, view_name, sql FROM duckdb_views() \
                 WHERE internal ORDER BY 1, 2",
            )
            .unwrap();
        let views: Vec<(String, String, String)> = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .unwrap()
            .map(|r| r.unwrap())
            .collect();
        let schemas: HashSet<&str> = views.iter().map(|v| v.0.as_str()).collect();
        for schema in ["main", "information_schema", "pg_catalog"] {
            assert!(schemas.contains(schema), "no internal views in {schema}");
        }
        // A view over a view that reaches outside reaches outside too.
        let mut reaching: HashSet<String> = HashSet::new();
        loop {
            let before = reaching.len();
            for (_, name, sql) in &views {
                let calls = calls_in(sql);
                if calls.iter().any(|c| is_refused_call(c))
                    || words_in(sql).iter().any(|w| reaching.contains(w))
                {
                    reaching.insert(name.to_ascii_lowercase());
                }
            }
            if reaching.len() == before {
                break;
            }
        }
        let mut unhandled: Vec<&String> = reaching
            .iter()
            .filter(|v| {
                !is_refused_relation(v) && !ALLOWED_REFUSED_BODIES.iter().any(|(a, _)| a == v)
            })
            .collect();
        unhandled.sort();
        assert!(
            unhandled.is_empty(),
            "built-in views over refused functions, neither refused nor allowed: {unhandled:?}"
        );
        for (name, why) in ALLOWED_REFUSED_BODIES {
            assert!(reaching.contains(*name), "{name} needs no allowance");
            assert!(!why.is_empty() && !why.contains('\n'), "{name}");
        }
    }

    fn refused(sql: &str) -> bool {
        the_select(sql).map_err(|e| e.code()).err() == Some("invalid")
    }

    #[test]
    fn the_allowed_table_functions_run_anywhere_and_others_nowhere() {
        for fine in [
            "select * from range(3)",
            "select * from Generate_Series(1, 3) as g(n)",
            "select * from (select * from range(3)) as t",
            "with c as (select * from unnest([1, 2])) select * from c",
            "select * from range(2) as r, lateral unnest([r.range]) as u(x)",
        ] {
            the_select(fine).unwrap_or_else(|e| panic!("{fine}: {e}"));
        }
        for bad in [
            "select * from duckdb_tables()",
            "select * from main.duckdb_settings()",
            "select * from (select * from json_each('[1]')) as t",
            "with c as (select * from repeat_row(1, num_rows := 2)) select * from c",
            "select * from range(2) as r, lateral summary(r) as s",
            "select * from range(2) where 1 in (select 1 from pragma_version())",
        ] {
            assert!(refused(bad), "{bad}");
        }
        // A scalar of a refused name is refused too.
        assert!(refused("select getenv('PATH')"));
        assert!(refused("select main.current_setting('secret_directory')"));
        assert!(refused("select write_log('x')"));
    }

    /// The instance's settings, secrets and extensions are refused by the
    /// walk, naming what was refused, however the query reaches them: the
    /// app's instance, which the agent's SQL reaches, has no lockdown.
    #[test]
    fn settings_functions_are_refused() {
        for (bad, name) in [
            ("SELECT * FROM duckdb_settings()", "duckdb_settings"),
            ("SELECT * FROM pg_catalog.pg_settings", "pg_settings"),
            ("SELECT * FROM duckdb_secrets()", "duckdb_secrets"),
            ("SELECT * FROM duckdb_extensions()", "duckdb_extensions"),
            // The same, reached by other spellings.
            ("SELECT * FROM pg_settings", "pg_settings"),
            ("SELECT * FROM system.pg_catalog.PG_SETTINGS", "pg_settings"),
            (
                "SELECT 1 WHERE EXISTS (SELECT 1 FROM \"pg_settings\")",
                "pg_settings",
            ),
            ("SELECT duckdb_settings()", "duckdb_settings"),
            ("SELECT main.Duckdb_Secrets()", "duckdb_secrets"),
        ] {
            let refusal = admit(bad).unwrap().unwrap_err();
            assert!(refusal.message.contains(name), "{bad}: {refusal:?}");
        }
        // A column or alias of the name is no read of the relation.
        for fine in [
            "SELECT 1 AS pg_settings",
            "SELECT pg_settings FROM (SELECT 1 AS pg_settings) AS t",
        ] {
            the_select(fine).unwrap_or_else(|e| panic!("{fine}: {e}"));
        }
    }

    #[test]
    fn file_and_indirection_functions_are_refused_by_the_parse() {
        for bad in [
            "select * from read_blob('c.duckdb')",
            "select * from READ_TEXT('c.duckdb.wal')",
            "select * from main.read_csv('x')",
            "select * from system.main.Read_Csv_Auto('x')",
            "select * from parquet_metadata('x')",
            "select * from glob('*')",
            "select * from sniff_csv('x')",
            "select * from query('select 1')",
            "select * from query_table('evtxtriage_events')",
            "select * from json_execute_serialized_sql('{}')",
            "select * from enable_logging()",
            "select * from enable_profiling()",
            "select * from force_checkpoint()",
            "select * from arrow_scan(0, 0, 0)",
            "select * from 'c.duckdb'",
            "select * from \"evidence/x.csv\"",
            "select (select count(*) from read_text('x')) as n",
            "with c as (select * from glob('*')) select * from c",
            "select 1 where exists (select 1 from query('select 2'))",
            "select read_blob is null from (select 1 as read_blob) t where length(read_text('x')) > 0",
        ] {
            assert!(refused(bad), "{bad}");
        }
        for fine in [
            "select 1 as read_count, 2 as query",
            "select query from (select 'x' as query) as read_csv",
            "select count(*) as read_count from ox.source",
            "select * from ox.meta",
        ] {
            the_select(fine).unwrap_or_else(|e| panic!("{fine}: {e}"));
        }
    }

    /// A `SHOW` or `DESCRIBE` lists what its own catalog and schema name,
    /// so those are held to the same qualifiers as a table's.
    #[test]
    fn show_is_held_to_the_case_qualifiers() {
        for bad in [
            "show tables from other",
            "show tables from other.main",
            "show tables from \"C:\\x\"",
        ] {
            assert!(refused(bad), "{bad}");
        }
        for fine in [
            "show tables",
            "show tables from ox",
            "describe",
            "describe ox.meta",
        ] {
            the_select(fine).unwrap_or_else(|e| panic!("{fine}: {e}"));
        }
    }

    /// Only names with a qualifier are kept for the catalogue check, each
    /// once, from anywhere in the tree.
    #[test]
    fn the_qualified_names_are_collected_from_every_depth() {
        let a = the_select(
            "with c as (select * from ox.source) \
             select * from c, evtxtriage_events, main.csv \
             where exists (select 1 from ox_case.main.x) and 1 in (select 1 from ox.source)",
        )
        .unwrap();
        let names: Vec<String> = a.qualified.iter().map(|n| n.join("|")).collect();
        assert_eq!(names, ["|ox|source", "|main|csv", "ox_case|main|x"]);
        let a = the_select("describe main.csv").unwrap();
        assert_eq!(a.qualified, [[String::new(), "main".into(), "csv".into()]]);
    }

    #[test]
    fn a_refusal_points_at_what_it_refused_in_characters() {
        let at = |sql: &str| admit(sql).unwrap().unwrap_err().position;
        assert_eq!(at("SELEC 1"), Some(0));
        assert_eq!(at("select * from read_text('x')"), Some(14));
        // `é` is two bytes and one character.
        assert_eq!(at("select 'é', getenv('x')"), Some(12));
        assert_eq!(at("select * from 'é/x.csv'"), Some(14));
        // Two statements: DuckDB gives no position.
        assert_eq!(at("select 1; select 2"), None);
        assert_eq!(char_offset("aé", 2), None, "not a character boundary");
        assert_eq!(char_offset("aé", 3), Some(2));
        assert_eq!(char_offset("a", NO_LOCATION), None);
    }

    #[test]
    fn only_one_select_parses_and_it_is_re_rendered() {
        let one = the_select("select 1 as a -- and then\n").unwrap();
        assert!(!one.select.contains("--"), "{}", one.select);
        for bad in [
            "",
            ";",
            "select 1; select 2",
            "select 1; /* */ delete from t",
            "delete from t",
            "explain select 1",
            "\u{0}",
            "select '",
        ] {
            assert!(refused(bad), "{bad:?}");
        }
    }

    /// The lookup resolves a name as DuckDB's binder does, in any case, and
    /// refuses one it would answer with a scan of a file.
    #[test]
    fn the_catalogue_check_resolves_as_the_binder_does() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE SCHEMA ox; CREATE TABLE ox.source (x INTEGER);")
            .unwrap();
        let check = |sql: &str| check_catalogued(&conn, &the_select(sql).unwrap().qualified);
        for fine in [
            "select * from ox.source",
            "select * from OX.Source",
            "select * from information_schema.tables",
            "select * from pg_catalog.pg_tables",
            "select * from system.main.duckdb_tables",
            "select * from system.duckdb_databases",
        ] {
            check(fine).unwrap_or_else(|e| panic!("{fine}: {e}"));
        }
        // The default database by its own name (`memory` here), which the
        // walk would refuse; only the lookup is tested.
        let own = [["memory", "ox", "source"].map(String::from)];
        check_catalogued(&conn, &own).unwrap();
        for bad in [
            "select * from main.csv",
            "select * from ox.csv",
            "select * from temp.csv",
            "select * from ox_case.main.source",
        ] {
            let e = check(bad).unwrap_err();
            assert_eq!(e.code(), "invalid", "{bad}: {e}");
        }
        assert!(check("select * from ox_case.main.source")
            .unwrap_err()
            .to_string()
            .contains("leave ox_case out"));
    }
}
