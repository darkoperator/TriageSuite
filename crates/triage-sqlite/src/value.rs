//! Typed SQLite cell values and the `Database` query/introspection API.

use rusqlite::types::ValueRef;

use crate::db::Database;

/// `query_rows_partial`'s result: the column count, the rows read, and the
/// error that stopped the read early, if any.
pub type PartialRows = (usize, Vec<Vec<SqliteValue>>, Option<rusqlite::Error>);

/// The statement's result column names. rusqlite's `column_names` panics on
/// a name that is not UTF-8, which damage to a database's schema text can
/// produce, so the call is guarded and such a statement is an error.
fn column_names(stmt: &rusqlite::Statement<'_>) -> Result<Vec<String>, rusqlite::Error> {
    // AssertUnwindSafe: the closure only reads the prepared statement's
    // column names into a fresh Vec; nothing it touches is observed after a
    // panic (the statement is dropped by the caller on the error path).
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        stmt.column_names()
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<String>>()
    }))
    .map_err(|_| {
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
            Some("a result column name is not valid UTF-8".into()),
        )
    })
}

/// One cell value read from a query, normalized to the five SQLite storage
/// classes. Tools match on this rather than juggling rusqlite generics.
#[derive(Debug, Clone, PartialEq)]
pub enum SqliteValue {
    Null,
    Integer(i64),
    Real(f64),
    Text(String),
    Blob(Vec<u8>),
}

impl SqliteValue {
    fn from_ref(v: ValueRef<'_>) -> SqliteValue {
        match v {
            ValueRef::Null => SqliteValue::Null,
            ValueRef::Integer(i) => SqliteValue::Integer(i),
            ValueRef::Real(f) => SqliteValue::Real(f),
            ValueRef::Text(t) => SqliteValue::Text(String::from_utf8_lossy(t).into_owned()),
            ValueRef::Blob(b) => SqliteValue::Blob(b.to_vec()),
        }
    }

    /// Convenience: the text of a `Text` cell, else `None`.
    pub fn as_text(&self) -> Option<&str> {
        match self {
            SqliteValue::Text(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// Convenience: the integer of an `Integer` cell, else `None`.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            SqliteValue::Integer(i) => Some(*i),
            _ => None,
        }
    }

    /// Convenience: the bytes of a `Blob` cell, else `None`.
    pub fn as_blob(&self) -> Option<&[u8]> {
        match self {
            SqliteValue::Blob(b) => Some(b.as_slice()),
            _ => None,
        }
    }
}

impl Database {
    /// True if a table (or view) with this exact name exists.
    pub fn table_exists(&self, name: &str) -> Result<bool, rusqlite::Error> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type IN ('table','view') AND name = ?1",
            [name],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    /// Run a query and collect every row as a `Vec<SqliteValue>` (column order
    /// follows the SELECT). Suitable for the small Timeline tables; not a
    /// streaming API.
    pub fn query(&self, sql: &str) -> Result<Vec<Vec<SqliteValue>>, rusqlite::Error> {
        let mut stmt = self.conn.prepare(sql)?;
        let col_count = stmt.column_count();
        let rows = stmt.query_map([], |row| {
            let mut cells = Vec::with_capacity(col_count);
            for i in 0..col_count {
                cells.push(SqliteValue::from_ref(row.get_ref(i)?));
            }
            Ok(cells)
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Like `query`, but also returns the result column names (the SQL aliases),
    /// in SELECT order. Used by the map engine to build dynamic CSV headers.
    pub fn query_with_columns(
        &self,
        sql: &str,
    ) -> Result<(Vec<String>, Vec<Vec<SqliteValue>>), rusqlite::Error> {
        let mut stmt = self.conn.prepare(sql)?;
        let columns = column_names(&stmt)?;
        let col_count = stmt.column_count();
        let rows = stmt.query_map([], |row| {
            let mut cells = Vec::with_capacity(col_count);
            for i in 0..col_count {
                cells.push(SqliteValue::from_ref(row.get_ref(i)?));
            }
            Ok(cells)
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok((columns, out))
    }

    /// Like `query_with_columns`, but a damaged database that fails part way
    /// through the rows keeps the rows read before the failure, with the
    /// error beside them. A statement that cannot be prepared gives no
    /// columns, no rows and the error.
    pub fn query_partial(
        &self,
        sql: &str,
    ) -> (Vec<String>, Vec<Vec<SqliteValue>>, Option<rusqlite::Error>) {
        let mut stmt = match self.conn.prepare(sql) {
            Ok(s) => s,
            Err(e) => return (Vec::new(), Vec::new(), Some(e)),
        };
        let columns = match column_names(&stmt) {
            Ok(c) => c,
            Err(e) => return (Vec::new(), Vec::new(), Some(e)),
        };
        let (rows, err) = step_rows(&mut stmt);
        (columns, rows, err)
    }

    /// Like `query_partial`, without reading the result column names, so a
    /// name that is not UTF-8 cannot stop the read: `Err` only when the
    /// statement cannot be prepared, else the column count, the rows read
    /// and the error that stopped them, if any. A caller that needs names
    /// takes them from `pragma_table_xinfo`, whose text cells decode lossily.
    pub fn query_rows_partial(&self, sql: &str) -> Result<PartialRows, rusqlite::Error> {
        let mut stmt = self.conn.prepare(sql)?;
        let count = stmt.column_count();
        let (rows, err) = step_rows(&mut stmt);
        Ok((count, rows, err))
    }
}

/// Steps a prepared statement to the end, keeping the rows read before any
/// error (a damaged page part way through a table).
fn step_rows(
    stmt: &mut rusqlite::Statement<'_>,
) -> (Vec<Vec<SqliteValue>>, Option<rusqlite::Error>) {
    let col_count = stmt.column_count();
    let mut out = Vec::new();
    let mut rows = match stmt.query([]) {
        Ok(r) => r,
        Err(e) => return (out, Some(e)),
    };
    loop {
        match rows.next() {
            Ok(Some(row)) => {
                let mut cells = Vec::with_capacity(col_count);
                for i in 0..col_count {
                    match row.get_ref(i) {
                        Ok(v) => cells.push(SqliteValue::from_ref(v)),
                        Err(e) => return (out, Some(e)),
                    }
                }
                out.push(cells);
            }
            Ok(None) => return (out, None),
            Err(e) => return (out, Some(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use std::path::Path;

    fn make(path: &Path) {
        let c = Connection::open(path).unwrap();
        c.execute_batch(
            "CREATE TABLE t(i INTEGER, r REAL, s TEXT, b BLOB, n);
             INSERT INTO t VALUES (7, 1.5, 'hi', x'00ff', NULL);",
        )
        .unwrap();
    }

    #[test]
    fn query_returns_typed_values_in_column_order() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("q.db");
        make(&p);
        let db = Database::open(&p).unwrap();
        let rows = db.query("SELECT i, r, s, b, n FROM t").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0], SqliteValue::Integer(7));
        assert_eq!(rows[0][1], SqliteValue::Real(1.5));
        assert_eq!(rows[0][2], SqliteValue::Text("hi".into()));
        assert_eq!(rows[0][3], SqliteValue::Blob(vec![0x00, 0xff]));
        assert_eq!(rows[0][4], SqliteValue::Null);
    }

    #[test]
    fn table_exists_detects_presence_and_absence() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("e.db");
        make(&p);
        let db = Database::open(&p).unwrap();
        assert!(db.table_exists("t").unwrap());
        assert!(!db.table_exists("Activity_PackageId").unwrap());
    }

    /// A table whose last b-tree page is damaged: the rows before it are
    /// kept, and the error is reported beside them rather than instead of
    /// them (AmcacheParser's `ReadTable`).
    #[test]
    fn query_partial_keeps_rows_before_a_malformed_page() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("damaged.db");
        {
            let c = Connection::open(&p).unwrap();
            c.execute_batch(
                "PRAGMA page_size = 4096;
                 CREATE TABLE t(s TEXT);",
            )
            .unwrap();
            let text = "x".repeat(200);
            let tx = c.unchecked_transaction().unwrap();
            for _ in 0..2000 {
                tx.execute("INSERT INTO t VALUES (?1)", [&text]).unwrap();
            }
            tx.commit().unwrap();
        }
        let mut bytes = std::fs::read(&p).unwrap();
        let last_page = bytes.len() - 4096;
        bytes[last_page] = 0xFF;
        std::fs::write(&p, &bytes).unwrap();

        let db = Database::open(&p).unwrap();
        let (cols, rows, err) = db.query_partial("SELECT * FROM t");
        assert_eq!(cols, vec!["s".to_string()]);
        assert!(
            !rows.is_empty() && rows.len() < 2000 && err.is_some(),
            "rows={} err={err:?}",
            rows.len()
        );
        assert!(rows
            .iter()
            .all(|r| r == &[SqliteValue::Text("x".repeat(200))]));
    }

    /// A column name that is not UTF-8 (damage to the schema text) is an
    /// error from both column-returning queries, not a panic in rusqlite's
    /// `column_names`.
    #[test]
    fn non_utf8_column_name_is_an_error_not_a_panic() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("name.db");
        {
            let c = Connection::open(&p).unwrap();
            c.execute_batch("CREATE TABLE t(qzqz TEXT); INSERT INTO t VALUES ('v');")
                .unwrap();
        }
        let mut bytes = std::fs::read(&p).unwrap();
        let at = bytes
            .windows(4)
            .position(|w| w == b"qzqz")
            .expect("column name in the schema text");
        bytes[at..at + 4].copy_from_slice(&[0xFF, 0xFE, 0xFF, 0xFE]);
        std::fs::write(&p, &bytes).unwrap();

        let db = Database::open(&p).unwrap();
        let (cols, rows, err) = db.query_partial("SELECT * FROM t");
        assert!(cols.is_empty() && rows.is_empty() && err.is_some());
        assert!(db.query_with_columns("SELECT * FROM t").is_err());
        // Without the names, the rows read.
        let (count, rows, err) = db.query_rows_partial("SELECT * FROM t").unwrap();
        assert_eq!(count, 1);
        assert_eq!(rows, vec![vec![SqliteValue::Text("v".into())]]);
        assert!(err.is_none());
        assert!(db.query_rows_partial("SELECT * FROM missing").is_err());
    }

    /// A statement that cannot be prepared: no columns, no rows, the error.
    #[test]
    fn query_partial_reports_a_prepare_error() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("p.db");
        make(&p);
        let db = Database::open(&p).unwrap();
        let (cols, rows, err) = db.query_partial("SELECT * FROM missing");
        assert!(cols.is_empty() && rows.is_empty() && err.is_some());
    }

    #[test]
    fn query_with_columns_returns_aliases_and_rows() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.db");
        make(&p);
        let db = Database::open(&p).unwrap();
        let (cols, rows) = db
            .query_with_columns("SELECT i AS ID, s AS 'Display Name' FROM t")
            .unwrap();
        assert_eq!(cols, vec!["ID".to_string(), "Display Name".to_string()]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0], SqliteValue::Integer(7));
        assert_eq!(rows[0][1], SqliteValue::Text("hi".into()));
    }
}
