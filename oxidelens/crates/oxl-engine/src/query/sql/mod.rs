//! The escape hatch: one read-only SELECT of the caller's own over the case,
//! and a description of what there is to select. All of the lockdown lives
//! in this module: the gate both paths share (`walk`), the command line's
//! locked instance (`locked`), and the app's path over a case it holds open
//! (`on_case`).
//!
//! The SQL text comes from outside, the data it reads is evidence an
//! attacker may have written, and an agent issuing it may be steered by that
//! evidence. So this path must be unable to change the case, read or write
//! any other file, reach the network or undo its own configuration. Each of
//! these layers is enough against a write on its own:
//!
//! 1. **One SELECT only.** DuckDB's own parser checks the text, on an
//!    in-memory instance with nothing attached: `json_serialize_sql`
//!    serializes SELECT statements only, so any other statement fails, and
//!    the parse must hold exactly one statement, so a second one after `;`
//!    (also one behind a comment) is refused. What runs is DuckDB's
//!    re-rendering of that one parsed SELECT, so comments and trailing text
//!    never reach execution.
//! 2. **Only computing functions.** The parse tree is walked and refused
//!    when any of these holds:
//!    - It reads from a table function (in FROM at any depth: top level,
//!      subquery, CTE, lateral join) that is not on the allowlist (ruling
//!      R17). Each allowed function computes rows from its arguments alone:
//!      - `range` and `generate_series`: a sequence of numbers or timestamps
//!        between two bounds;
//!      - `unnest`: the elements of a list or struct value it is given.
//!
//!      Everything else is refused, which includes the file readers, the
//!      statement-in-a-value indirections (`query`, `query_table`,
//!      `json_execute_serialized_sql`), the logging, profiling and
//!      checkpoint controls, `arrow_scan` (raw pointers) and the catalog
//!      functions. A table function a DuckDB upgrade adds is refused until
//!      someone allows it.
//!    - It calls, in any position, a name starting `read_`, `parquet_` or
//!      `arrow_scan`, or one of `getenv`, `current_setting`, `glob`,
//!      `sniff_csv`, `query`, `query_table`, `json_execute_serialized_sql`,
//!      `enable_logging`, `disable_logging`, `truncate_duckdb_logs`,
//!      `write_log`, `enable_profiling`, `disable_profiling`, `checkpoint`,
//!      `force_checkpoint`, `nextval`, `currval`, `duckdb_settings`,
//!      `duckdb_secrets`, `duckdb_extensions`, `duckdb_logs` (with
//!      `duckdb_logs_parsed` and `duckdb_log_contexts`), and DuckDB 2.0's
//!      grammar-extension and external-resource functions (the full list is
//!      `walk::REFUSED_FUNCTIONS`). They read files, the environment, a
//!      setting, the instance's secrets, extensions or log,
//!      hide a statement in a value, advance or read a sequence (the case's
//!      id allocation, not its data), or change the instance's state. A
//!      scalar of one of these names is refused like the table function.
//!      The name is the parser's: quotes removed and any schema or catalog
//!      qualifier apart, so `"NEXTVAL"(…)` and `main.nextval(…)` are
//!      refused as `nextval(…)` is.
//!    - It names the relation `pg_settings` (`pg_catalog`'s view of every
//!      setting) or `duckdb_logs` (the view of the instance's log), under
//!      any qualifier or none, in any case: the walk does not read a view's
//!      body, so DuckDB's built-in views over a refused function are refused
//!      by name.
//!    - It names a table that is not the case's own. DuckDB answers a name
//!      it cannot find with a replacement scan of the file that the whole
//!      qualified name spells (`one.duckdb`, `main.csv`,
//!      `"C:\dir\one"."duckdb"`), so:
//!      - a path character (`.`, `/`, `\`, `:`) in any part (catalog,
//!        schema or table) is refused, which covers a quoted string in FROM
//!        (`FROM 'x.csv'` names the table `x.csv`);
//!      - a catalog qualifier must be one of these, in any case:
//!        - `ox_case`: the case itself, as the locked path attaches it;
//!        - `system`: DuckDB's built-in, read-only catalog;
//!        - `temp`: the connection's temporary catalog, which nothing can
//!          write to on either path, so it is always empty.
//!      - a schema qualifier must be one of these (or one of the catalogs
//!        above, since `a.b` is `catalog.table` to the binder as well), in
//!        any case:
//!        - `main` and `ox`: the relation views and the case tables;
//!        - `src_<digits>`: loaded data, which is case data like the views
//!          over it, superseded rows included, and is read the same way;
//!        - `information_schema` and `pg_catalog`: DuckDB's read-only
//!          catalog views. They describe the case's schema, and also the
//!          instance (`pg_catalog.pg_settings`, which lists every setting,
//!          is refused by name above).
//!
//!      Any other qualifier is refused rather than looked up. The catalog
//!      and schema a `SHOW` or `DESCRIBE` lists are held to the same rule.
//!    - A qualified table name that passes all of that must still be a
//!      table or view of the instance the query runs on, looked up before
//!      the query runs (`walk::check_catalogued`): `main.csv` has allowed
//!      parts and is a scan of `./main.csv` when no relation has that name.
//!      An unqualified name has no `.` (refused above), so DuckDB's scans,
//!      which go by a file's extension, never answer one.
//!
//!    This layer exists because the next one has a gap on the locked path,
//!    and because the app's path does not have the next one at all: DuckDB
//!    keeps an attached database's own files readable with external access
//!    off, so without it `read_blob` of the case file or its write-ahead log
//!    would return raw pages, free blocks of deleted notes and removed
//!    sources included.
//! 3. **A separate, locked instance** (the locked path only). A second
//!    in-memory instance with extension auto-install and auto-load off and
//!    no temporary directory (nothing spills to disk; a query needing more
//!    than `SQL_MEMORY_LIMIT` fails) attaches the case `READ_ONLY`, then
//!    sets `enable_external_access = false` (no file, network or
//!    environment access) and `lock_configuration = true` (no `SET` can
//!    undo it). The lockdown is probed before anything runs; if a probe
//!    succeeds or a setting did not take, nothing does (`internal`).
//!
//!    A Parquet source's views read its files in the case data folder, so
//!    exactly those files, each by its full path, are allowed
//!    (`allowed_paths`) before access goes off; the rest of the data folder
//!    (its `tmp` included) stays refused. DuckDB allows a path for writing
//!    as much as for reading (measured on 1.5.5: `COPY … TO` an allowed
//!    file with `USE_TMP_FILE false` overwrote it, and with
//!    `PER_THREAD_OUTPUT, OVERWRITE` deleted it; allowing the folder let a
//!    COPY create files in it), so the files are sealed when a load writes
//!    them: read-only, and on Unix in a folder that takes no new file and
//!    lets none be deleted. The probe copies into the data folder and each
//!    allowed file's folder, and checks that every allowed file refuses to
//!    open for writing (and on Unix that its folder refuses a new file);
//!    any of them that gets through fails the lockdown. A read-write open
//!    seals the folders again, should a copy have lost the marks.
//! 4. **Never a writer.** On the locked path the case is only ever attached
//!    read-only, and a probe that tries to create a table in it must fail.
//!    On the app's path the statement runs inside `BEGIN … ROLLBACK` on a
//!    connection of its own.
//!
//! **The app's path** (`query_sql_on`, ruling Q1). The app holds the case
//! open read-write, so the locked path cannot attach it. In the app the
//! query runs on the case's own instance instead: a `Case::try_clone` made
//! for that one call, used for nothing else, with layers 1 and 2 as above
//! and the statement inside `BEGIN … ROLLBACK`. Its time limit and its
//! cancel interrupt that connection only (DuckDB's interrupt is per
//! connection). Memory is the instance's `memory_limit`, which every case
//! open bounds by `CASE_MEMORY_LIMIT`, with spill to the case's own temporary
//! directory bounded by `CASE_SPILL_MAX`. Every case open turns extension
//! auto-install, auto-load and community extensions off (`case::connect`), so no query
//! can bring in code that reads the network. External access stays on and
//! the configuration unlocked, because loading reads the run's CSV files on
//! the writer; layer 2 is therefore all that stands between an app query
//! and the file system, and the hostile suite in `tests/sql_app.rs` pins
//! the routes known. Two more differences:
//!
//! - In the app the case is the instance's default database, not
//!   `ox_case`: a name qualified by `ox_case` is no relation there and is
//!   refused. Unqualified names, and `main.`, `ox.` and `src_<n>.` ones,
//!   read the same on both paths.
//! - The app's instance can see what the locked one never has: a database
//!   another connection attached, another connection's activity in the
//!   system views. Those catalogs fail the qualifier rule; their names and
//!   paths show in the system views (`duckdb_databases`).
//!
//! Three limits of the above:
//!
//! - `SQL_MEMORY_LIMIT` is per DuckDB instance, and each locked call opens
//!   its own instance, so calls running at once can together hold more than
//!   it. Some allocations DuckDB does not track at all (one huge string from
//!   `repeat`, for one).
//! - The parse gate (layers 1 and 2) checks the caller's text only. A view
//!   stored in the case runs as it is stored, with only the instance's
//!   lockdown (layer 3, the locked path) behind it, and nothing at all on
//!   the app's path. The engine writes every view a case it made holds, so
//!   this is a trust boundary: the case files are the analyst's own. A case
//!   file from elsewhere is as trusted as its author.
//! - A timestamp at the top level of a result is rendered as R1 UTC text; one
//!   nested inside a STRUCT, LIST or MAP is rendered as DuckDB casts it to
//!   text.
//!
//! What a query reaches, then: the case's tables and views by name (in
//! `main`, `ox` and `src_<n>`), scalar functions, the allowed table
//! functions, and DuckDB's own system views. That last group is wider than
//! the case: the system views reached by bare name (`duckdb_databases` and
//! the like are views, and the allowlist covers table functions only) and
//! the `information_schema` and `pg_catalog` views describe the instance,
//! which includes the case file's full path (`duckdb_databases`). Whatever
//! they return comes back inside the CLI's untrusted wrapper like every
//! other result.
//!
//! What a query does not reach: the catalog table functions
//! (`duckdb_tables()` and the like; `describe` is how a caller learns the
//! schema), the instance's settings (`current_setting`, `duckdb_settings`,
//! `pg_settings`, which hold paths under the OS user's profile, the
//! `secret_directory` setting for one), its secrets and extensions (refused
//! by name, since the app's instance, which the agent's SQL reaches, has no
//! lockdown), any file's contents through a reader or a replacement scan
//! (the case file's own bytes included), the network and the environment.
//!
//! On the locked path the case is attached as the default database, so the
//! relations' views are in `main`, the case tables in `ox` and loaded data
//! in `src_<n>`, just as they are to the engine itself. Attaching takes the
//! file's lock, so the caller must not hold the case open read-write
//! meanwhile.

mod locked;
mod on_case;
mod schema;
mod walk;

pub use locked::{describe, query_sql, query_sql_within};
pub use on_case::{describe_on, query_sql_on, sql_export};
pub(crate) use on_case::{query_sql_engine, SqlStop};
#[cfg(feature = "test-support")]
pub use schema::describe_case_bounded;
pub use schema::{describe_case, DescribedCase};

use super::page::clip_text;
use super::{check_offset, ISO_FORMAT};
use crate::catalog::TimeSemantics;
use crate::error::{EngineError, Result};
use crate::listing::check_limit;
use crate::query::CELL_CAP;
use duckdb::types::Value as SqlValue;
use duckdb::{params_from_iter, Connection};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};
use triage_core::output::duckdb::sql::quote_ident;

/// The most memory one query on the locked path may use. Nothing spills to
/// disk, so a query that needs more fails rather than writing a temporary
/// file.
pub const SQL_MEMORY_LIMIT: &str = "2GiB";

/// The columns' DuckDB type names whose values render as R1 text. A
/// TIMESTAMP of any precision holds no zone; a TIMESTAMP WITH TIME ZONE is
/// an instant (`time_semantics_of`).
const TIMESTAMP_TYPES: [&str; 5] = [
    "TIMESTAMP",
    "TIMESTAMP_S",
    "TIMESTAMP_MS",
    "TIMESTAMP_NS",
    "TIMESTAMP WITH TIME ZONE",
];

/// The DuckDB type name of an instant: its value renders as UTC with `Z`.
const INSTANT_TYPE: &str = "TIMESTAMP WITH TIME ZONE";

/// R1 text without the `Z`: a time whose zone is not known (ruling R-F1).
const ZONELESS_FORMAT: &str = "%Y-%m-%dT%H:%M:%S.%f";

/// What a result column of DuckDB type `sql_type` says of its times
/// (ruling R-F1): `Utc` for a TIMESTAMP WITH TIME ZONE, `Unknown` for a
/// TIMESTAMP of any precision, which holds no zone whatever the catalog
/// says of the column it came from (SQL sees the type, not the catalog);
/// `None` for anything else.
fn time_semantics_of(sql_type: &str) -> Option<TimeSemantics> {
    if sql_type == INSTANT_TYPE {
        Some(TimeSemantics::Utc)
    } else if TIMESTAMP_TYPES.contains(&sql_type) {
        Some(TimeSemantics::Unknown)
    } else {
        None
    }
}

/// The name and type of the column a result names its rows by: the engine's
/// row id, which annotations and the grid take.
const ROW_ID_COLUMN: (&str, &str) = ("_ox_row", "BIGINT");

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct SqlResult {
    pub columns: Vec<String>,
    /// Each column's DuckDB type name.
    pub types: Vec<String>,
    /// What each column's times are (ruling R-F1): `utc` for a TIMESTAMP
    /// WITH TIME ZONE, `unknown` for a TIMESTAMP (it holds no zone), null
    /// for a column that is not a time.
    #[cfg_attr(feature = "ts", ts(as = "Vec<Option<crate::ts::TimeSemanticsTs>>"))]
    pub time_semantics: Vec<Option<TimeSemantics>>,
    /// Each cell as text. A time as the query typed it, never converted to
    /// a display zone: an instant (`utc`) as `YYYY-MM-DDTHH:MM:SS.ffffffZ`, a
    /// zone-unknown one as the same without the `Z`. (The engine's own
    /// checks read every time as UTC with `Z`: they read columns the catalog
    /// types as UTC.)
    pub rows: Vec<Vec<Option<String>>>,
    /// More rows exist past this page.
    pub truncated: bool,
    /// Some cell was longer than `CELL_CAP` characters and was cut.
    pub cells_clipped: bool,
    /// The index of the first column named `_ox_row` of type `BIGINT`: the
    /// row id of a relation's row, which a result can then be acted on by.
    pub row_id_column: Option<u32>,
}

/// What `sql_check` says of a query's text.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct SqlCheck {
    /// The text passes the gate: exactly one SELECT, nothing refused.
    pub ok: bool,
    /// Why not, when it does not.
    pub message: Option<String>,
    /// Where in the text, in characters from 0, when DuckDB says.
    pub position: Option<u32>,
    /// The text's placeholders, each once, in the order first used
    /// (`params_of`), whether it passes or not: the SQL tab's fill-in
    /// boxes. None for a text over `SQL_TEXT_MAX`, which is not scanned.
    pub params: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct DescribedColumn {
    pub name: String,
    pub sql_type: String,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(feature = "ts", derive(ts_rs::TS))]
pub struct Described {
    pub schema: String,
    pub name: String,
    /// `table` or `view`.
    pub kind: String,
    pub comment: Option<String>,
    pub rows: Option<u64>,
    pub columns: Vec<DescribedColumn>,
}

/// The time a query may run unless its caller sets another.
pub const SQL_TIME_LIMIT: Duration = Duration::from_secs(30);
/// The most time a caller may give a query.
pub const SQL_TIME_LIMIT_MAX: Duration = Duration::from_secs(600);

/// The least time a caller may give a query.
const SQL_TIME_LIMIT_MIN: Duration = Duration::from_secs(1);

/// Characters in one query's SQL. Binding cannot be interrupted, and takes
/// about a millisecond per relation the SQL names per source that relation
/// holds (each relation's view has one arm per active source), so this cap
/// is one of the two things that bound how far past its time a query can
/// run; the other, the number of sources, is the case's. On a 32-thread
/// machine, binding the slowest query this long found (a union of some
/// 2,400 references to the widest view of a one-run case) took about 3 s.
/// It leaves room for an `IN` list of a thousand hashes.
pub const SQL_TEXT_MAX: usize = 100_000;

/// Check `sql` with layers 1 and 2 only, the gate every query passes first,
/// without opening a case or reading data: the editor's check as the
/// analyst types. `ok: false` with the reason, and DuckDB's position when it
/// gives one, for a text over `SQL_TEXT_MAX` characters, anything that is
/// not exactly one SELECT, and anything the walk refuses. A qualified name
/// is looked up only when the query runs, so a name the case does not have
/// passes here. Beside the verdict, the text's placeholders (`params_of`),
/// so the window never scans for them itself. `Err` only for a fault of the
/// parser itself.
pub fn sql_check(sql: &str) -> Result<SqlCheck> {
    if let Err(EngineError::Invalid(message)) = check_text(sql) {
        return Ok(SqlCheck {
            ok: false,
            message: Some(message),
            position: None,
            params: Vec::new(),
        });
    }
    let params = crate::notebook::params_of(sql);
    Ok(match walk::admit(sql)? {
        Ok(_) => SqlCheck {
            ok: true,
            message: None,
            position: None,
            params,
        },
        Err(refusal) => SqlCheck {
            ok: false,
            message: Some(refusal.message),
            position: refusal.position,
            params,
        },
    })
}

/// `Invalid` for SQL over `SQL_TEXT_MAX` characters.
fn check_text(sql: &str) -> Result<()> {
    let chars = sql.chars().count();
    if chars > SQL_TEXT_MAX {
        return Err(EngineError::Invalid(format!(
            "a query is at most {SQL_TEXT_MAX} characters, not {chars}"
        )));
    }
    Ok(())
}

/// The checks of a query's request both paths make before anything is
/// parsed: the page, the time limit and the text's length.
fn check_request(sql: &str, limit: u32, offset: u64, time_limit: Duration) -> Result<()> {
    check_limit(limit)?;
    check_offset(offset)?;
    if !(SQL_TIME_LIMIT_MIN..=SQL_TIME_LIMIT_MAX).contains(&time_limit) {
        return Err(EngineError::Invalid(format!(
            "a query's time limit is {} to {}, not {}",
            seconds(SQL_TIME_LIMIT_MIN),
            seconds(SQL_TIME_LIMIT_MAX),
            seconds(time_limit)
        )));
    }
    check_text(sql)
}

/// The error a cancelled query ends with.
fn cancelled() -> EngineError {
    EngineError::Invalid("cancelled".to_string())
}

/// When a query's time is up, the limit it was given, and the flag that
/// cancels it, if it has one.
struct Budget<'a> {
    deadline: Instant,
    limit: Duration,
    cancel: Option<&'a AtomicBool>,
}

impl<'a> Budget<'a> {
    /// A budget of `limit` from now.
    fn new(limit: Duration, cancel: Option<&'a AtomicBool>) -> Budget<'a> {
        Budget {
            deadline: Instant::now() + limit,
            limit,
            cancel,
        }
    }

    /// The error a query that ran out of time ends with.
    fn spent(&self) -> EngineError {
        EngineError::Invalid(format!(
            "the query ran past its time limit of {} and was stopped; narrow it, or give it \
             more time (at most {})",
            seconds(self.limit),
            seconds(SQL_TIME_LIMIT_MAX)
        ))
    }

    /// `cancelled` once the flag is set, the time-limit error once the time
    /// is up: what a call checks between its statements, since a statement
    /// begun after the time is up runs to its end if it is a bind.
    fn check(&self) -> Result<()> {
        if self.cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
            return Err(cancelled());
        }
        if Instant::now() >= self.deadline {
            return Err(self.spent());
        }
        Ok(())
    }
}

/// Why a watchdog interrupted its connection, if it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stopped {
    No = 0,
    TimeUp = 1,
    Cancelled = 2,
}

impl Stopped {
    fn from_u8(v: u8) -> Stopped {
        match v {
            1 => Stopped::TimeUp,
            2 => Stopped::Cancelled,
            _ => Stopped::No,
        }
    }
}

/// `run` on `conn`, watched by a `Watchdog` over `budget` that is stopped
/// before this returns; its result as `timed` reports it.
fn watched<T>(
    conn: &Connection,
    budget: &Budget<'_>,
    run: impl FnOnce() -> Result<T>,
) -> Result<T> {
    std::thread::scope(|scope| {
        let watchdog = Watchdog::start(scope, conn, budget.deadline, budget.cancel);
        let result = run();
        timed(watchdog.stop(), budget, result)
    })
}

/// No time limit, for `interruptible`: a year, which no read reaches.
const NO_TIME_LIMIT: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// `run` on `conn`, interrupted in the middle of a statement once `cancel`
/// is set: the SQL path's own watchdog on that connection alone, with no
/// time limit. For an engine read on a connection of its own (a fan
/// worker's), which the case's interrupt handle does not reach. A
/// statement the cancel interrupted ends `Invalid` "cancelled"; any other
/// outcome is the statement's own.
pub(crate) fn interruptible<T>(
    conn: &Connection,
    cancel: &AtomicBool,
    run: impl FnOnce() -> Result<T>,
) -> Result<T> {
    watched(conn, &Budget::new(NO_TIME_LIMIT, Some(cancel)), run)
}

/// Whether `e` is DuckDB's error for a statement its connection's interrupt
/// stopped. DuckDB gives it no code of its own, only this text.
pub(crate) fn is_interrupt(e: &duckdb::Error) -> bool {
    e.to_string().starts_with("INTERRUPT Error")
}

/// `result` as the call reports it: the time-limit error when the watchdog
/// interrupted for the time, `cancelled` when it interrupted for the cancel,
/// and as it is otherwise. A query that finished, or failed on its own, as
/// its time ran out keeps its own outcome.
fn timed<T>(stopped: Stopped, budget: &Budget<'_>, result: Result<T>) -> Result<T> {
    match result {
        Err(EngineError::Db(e)) if is_interrupt(&e) => match stopped {
            Stopped::TimeUp => Err(budget.spent()),
            Stopped::Cancelled => Err(cancelled()),
            Stopped::No => Err(EngineError::Db(e)),
        },
        other => other,
    }
}

/// `d` as the CLI spells a time limit: whole seconds, or tenths below that.
fn seconds(d: Duration) -> String {
    if d.subsec_nanos() == 0 {
        format!("{} s", d.as_secs())
    } else {
        format!("{:.1} s", d.as_secs_f64())
    }
}

/// Interrupts a connection's running statement once a time limit passes or
/// a cancel flag is set.
///
/// DuckDB clears an interrupt when the next statement starts, and a call
/// runs several (the DESCRIBE that names the columns, then the page), so
/// once it fires the watchdog keeps interrupting until it is stopped: a
/// statement started after the first interrupt is interrupted too. The
/// interrupt is the connection's own (`Connection::interrupt_handle`): no
/// other connection to the same instance is stopped by it.
///
/// Its thread is a scoped one, stopped and joined when the watchdog is
/// stopped or dropped, so it never outlives the call and never interrupts a
/// connection being closed.
struct Watchdog<'scope> {
    stop: Option<mpsc::Sender<()>>,
    stopped: Arc<AtomicU8>,
    /// Set by the thread as it returns; what a test reads to see that the
    /// thread is gone once the watchdog is.
    #[cfg_attr(not(test), allow(dead_code))]
    finished: Arc<AtomicBool>,
    thread: Option<std::thread::ScopedJoinHandle<'scope, ()>>,
}

impl<'scope> Watchdog<'scope> {
    /// How often a fired watchdog interrupts again.
    const REPEAT: Duration = Duration::from_millis(50);
    /// How often a watchdog with a cancel flag looks at it.
    const POLL: Duration = Duration::from_millis(25);

    /// Watch `conn` until `deadline`, and while `cancel` is unset. The
    /// deadline is fixed by the caller, so however late the thread first
    /// runs, the time counts from the call.
    fn start<'env>(
        scope: &'scope std::thread::Scope<'scope, 'env>,
        conn: &Connection,
        deadline: Instant,
        cancel: Option<&'scope AtomicBool>,
    ) -> Watchdog<'scope> {
        let handle = conn.interrupt_handle();
        let (stop, stop_rx) = mpsc::channel::<()>();
        let stopped = Arc::new(AtomicU8::new(Stopped::No as u8));
        let finished = Arc::new(AtomicBool::new(false));
        let (why, done) = (Arc::clone(&stopped), Arc::clone(&finished));
        let thread = scope.spawn(move || {
            let fired = loop {
                if cancel.is_some_and(|c| c.load(Ordering::SeqCst)) {
                    break Stopped::Cancelled;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break Stopped::TimeUp;
                }
                let wait = if cancel.is_some() {
                    left.min(Self::POLL)
                } else {
                    left
                };
                // A message or a dropped sender both mean the call is over.
                if stop_rx.recv_timeout(wait) != Err(RecvTimeoutError::Timeout) {
                    done.store(true, Ordering::SeqCst);
                    return;
                }
            };
            why.store(fired as u8, Ordering::SeqCst);
            loop {
                handle.interrupt();
                if stop_rx.recv_timeout(Self::REPEAT) != Err(RecvTimeoutError::Timeout) {
                    break;
                }
            }
            done.store(true, Ordering::SeqCst);
        });
        Watchdog {
            stop: Some(stop),
            stopped,
            finished,
            thread: Some(thread),
        }
    }

    /// Stop watching; whether, and why, it interrupted.
    fn stop(mut self) -> Stopped {
        self.halt();
        Stopped::from_u8(self.stopped.load(Ordering::SeqCst))
    }

    /// End the thread and wait for it.
    fn halt(&mut self) {
        // Dropping the sender ends the thread's wait at once.
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for Watchdog<'_> {
    fn drop(&mut self) {
        self.halt();
    }
}

/// The kinds of DuckDB error, as its messages begin (`Binder Error: …`),
/// that a mistake in the query's own text or in what it asks of the data
/// causes: a name that does not exist, a type that does not fit, a value
/// that does not convert or overflows, a bad regex, a function DuckDB does
/// not have here. Any other kind (`INTERNAL`, `IO`, `Connection`, and
/// `Not implemented`, `Invalid type` and `Unknown Type`, which DuckDB's own
/// internals raise as often as a query does) is a fault on this side and
/// stays `engine`.
const CALLER_MISTAKES: [&str; 13] = [
    "Binder",
    "Catalog",
    "Conversion",
    "Decimal",
    "Divide by Zero",
    "Invalid Input",
    "Mismatch Type",
    "Missing Extension",
    "Out of Range",
    "Parameter Not Allowed",
    "Parameter Not Resolved",
    "Parser",
    "Syntax",
];

/// A failure of the caller's SELECT, as the error it is: `Invalid` with
/// DuckDB's own reason when the query asked for something it cannot have
/// (`CALLER_MISTAKES`, or more memory than the instance gives it), and the
/// engine error it is otherwise.
///
/// A view of the case that no longer binds fails with the same `Binder` and
/// `Catalog` errors as a caller's misspelt name, and is reported the same
/// way here; DuckDB's reason then names a table the caller never wrote.
/// Telling the two apart was tried and dropped: checking only the views a
/// query reached means redoing DuckDB's name resolution (CTE scope and
/// order, lazily bound CTEs, catalog search), and checking every view means
/// binds that no interrupt stops (DuckDB does not look for one while
/// binding: an interrupted 1.6 s bind took 1.6 s), which could hold the case
/// past the query's time limit. The engine rebuilds its views in the same
/// transaction as every change, so such a view means a damaged case, which
/// every other command, reading through the engine's own path, reports as
/// `engine`.
fn query_failure(e: duckdb::Error) -> EngineError {
    let message = e.to_string();
    if message.starts_with("Out of Memory Error") {
        return EngineError::Invalid(format!(
            "the query needs more memory than a query may use here ({SQL_MEMORY_LIMIT} on the \
             command line's path, the case's memory limit in the app, at most 8 GiB); narrow \
             it or aggregate it further"
        ));
    }
    let kind = message.split_once(" Error: ").map(|(kind, _)| kind);
    if kind.is_some_and(|kind| CALLER_MISTAKES.contains(&kind)) {
        return EngineError::Invalid(format!("the query failed: {}", without_pointer(&message)));
    }
    e.into()
}

/// `message` without the `LINE n:` pointer DuckDB ends it with, which points
/// into the SQL it ran (the caller's SELECT wrapped in the engine's own),
/// not into anything the caller wrote. Only a trailing block of that shape
/// is cut: a blank line, `LINE <digits>:`, then a caret line at the end,
/// one `^` (DuckDB 1.x) or a run of them under the whole token (DuckDB 2.0).
fn without_pointer(message: &str) -> &str {
    let Some(at) = message.rfind("\n\nLINE ") else {
        return message;
    };
    let pointer = &message[at + "\n\nLINE ".len()..];
    let numbered = pointer
        .split_once(':')
        .is_some_and(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    let caret = pointer.rsplit_once('\n').is_some_and(|(_, last)| {
        let last = last.trim();
        !last.is_empty() && last.bytes().all(|b| b == b'^')
    });
    if numbered && caret {
        message[..at].trim_end()
    } else {
        message
    }
}

/// The names and DuckDB type names of `select`'s columns, from the binder
/// alone, so an empty result still has them.
fn columns_of(conn: &Connection, select: &str) -> Result<(Vec<String>, Vec<String>)> {
    let mut columns = Vec::new();
    let mut types = Vec::new();
    let mut stmt = conn
        .prepare(&format!("DESCRIBE {select}"))
        .map_err(query_failure)?;
    let mut rows = stmt.query([]).map_err(query_failure)?;
    while let Some(r) = rows.next().map_err(query_failure)? {
        columns.push(r.get::<_, String>(0)?);
        types.push(r.get::<_, String>(1)?);
    }
    Ok((columns, types))
}

/// The most characters one cell of an engine-authored query may hold
/// (`Cells::Whole`): 1 Mi characters. Its cells are read whole because they
/// become filter values and dialog text that must be exact, so a cell over
/// this is not cut but refused, `Internal`: a value that long is nothing an
/// inventory note, a log file path or a tool's error should hold, and a
/// page of at most `MAX_LIMIT` rows of them stays bounded.
pub const ENGINE_CELL_MAX: usize = 1 << 20;

/// How a result's cells are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cells {
    /// Cut to `CELL_CAP` characters, as every caller's page is.
    Clipped,
    /// Whole, up to `ENGINE_CELL_MAX` characters: the engine's own checks.
    Whole,
}

/// `select` (an admitted SELECT) on `conn`: up to `limit` rows from
/// `offset`, every cell as text, read as `cells` says, within `budget`.
fn run_select(
    conn: &Connection,
    select: &str,
    limit: u32,
    offset: u64,
    budget: &Budget<'_>,
    cells_read: Cells,
) -> Result<SqlResult> {
    let (columns, types) = columns_of(conn, select)?;
    // The page binds the SELECT again, and a bind runs to its end however
    // often it is interrupted: once the first used up the time, or the call
    // was cancelled meanwhile, the second is not begun.
    budget.check()?;

    // The result's columns are renamed by position, which reaches each one
    // even where the query gave two the same name. Each text is cut a
    // character past the cap in SQL, as a page's are.
    let aliases: Vec<String> = (0..columns.len())
        .map(|i| quote_ident(&format!("ox_c{i}")))
        .collect();
    let cells: Vec<String> = aliases
        .iter()
        .zip(&types)
        .map(|(c, t)| {
            let text = if TIMESTAMP_TYPES.contains(&t.as_str()) {
                // An instant is UTC with `Z`; a TIMESTAMP holds no zone, so a
                // `Z` would assert one (ruling R-F1). The engine's own checks
                // read columns typed as UTC, and take every time with `Z`.
                let format = if cells_read == Cells::Whole || t.as_str() == INSTANT_TYPE {
                    ISO_FORMAT
                } else {
                    ZONELESS_FORMAT
                };
                format!(
                    "CASE WHEN isfinite(TRY_CAST({c} AS TIMESTAMP)) \
                     THEN strftime(TRY_CAST({c} AS TIMESTAMP), '{format}') \
                     ELSE CAST({c} AS VARCHAR) END"
                )
            } else {
                format!("CAST({c} AS VARCHAR)")
            };
            match cells_read {
                Cells::Clipped => format!("left({text}, {})", CELL_CAP + 1),
                // One past the ceiling, so a cell over it is seen, not
                // read in full.
                Cells::Whole => format!("left({text}, {})", ENGINE_CELL_MAX + 1),
            }
        })
        .collect();
    let sql = format!(
        "SELECT {} FROM ({select}) AS ox_q({}) LIMIT ? OFFSET ?",
        cells.join(", "),
        aliases.join(", ")
    );
    let page_params = [
        SqlValue::BigInt(i64::from(limit) + 1),
        SqlValue::UBigInt(offset),
    ];

    let row_id_column = columns
        .iter()
        .zip(&types)
        .position(|(c, t)| (c.as_str(), t.as_str()) == ROW_ID_COLUMN)
        .and_then(|i| u32::try_from(i).ok());
    let time_semantics = types.iter().map(|t| time_semantics_of(t)).collect();
    let mut out = SqlResult {
        columns,
        types,
        time_semantics,
        rows: Vec::new(),
        truncated: false,
        cells_clipped: false,
        row_id_column,
    };
    let width = out.columns.len();
    let mut stmt = conn.prepare(&sql).map_err(query_failure)?;
    let mut rows = stmt
        .query(params_from_iter(page_params))
        .map_err(query_failure)?;
    while let Some(r) = rows.next().map_err(query_failure)? {
        if out.rows.len() == limit as usize {
            out.truncated = true;
            break;
        }
        let mut row = Vec::with_capacity(width);
        for i in 0..width {
            let (text, clipped) = match cells_read {
                Cells::Clipped => clip_text(r.get(i)?),
                Cells::Whole => {
                    let text: Option<String> = r.get(i)?;
                    if text
                        .as_deref()
                        .is_some_and(|t| t.chars().nth(ENGINE_CELL_MAX).is_some())
                    {
                        return Err(EngineError::Internal(format!(
                            "a cell of column {} is over {ENGINE_CELL_MAX} characters, more \
                             than an engine query reads",
                            out.columns[i]
                        )));
                    }
                    (text, false)
                }
            };
            out.cells_clipped |= clipped;
            row.push(text);
        }
        out.rows.push(row);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failure(message: &str) -> duckdb::Error {
        duckdb::Error::DuckDBFailure(duckdb::ffi::Error::new(1), Some(message.to_string()))
    }

    fn classify(message: &str) -> EngineError {
        query_failure(failure(message))
    }

    /// Only a mistake in the query is the caller's: a fault on this side,
    /// or a message that names no kind, stays `engine`.
    #[test]
    fn only_the_callers_mistakes_are_invalid() {
        for message in [
            "Binder Error: Referenced column \"x\" not found",
            "Catalog Error: Table with name t does not exist!",
            "Conversion Error: Could not convert string 'a' to INT32",
            "Out of Range Error: Overflow in addition",
            "Invalid Input Error: Regex compile error",
        ] {
            let e = classify(message);
            assert_eq!(e.code(), "invalid", "{message}");
            assert!(e.to_string().contains(message), "{e}");
        }
        assert!(classify("Out of Memory Error: x")
            .to_string()
            .contains(SQL_MEMORY_LIMIT));
        for message in [
            "INTERNAL Error: Attempted to access index 3",
            "IO Error: Could not read from file",
            "Connection Error: closed",
            "FATAL Error: database invalidated",
            "something without a kind",
            // A kind is the text before the first " Error: ", whole.
            "Binderish Error: x",
            "IO Error: Binder Error: x",
            // Reviewed: these come from DuckDB's own internals as often as
            // from a query, so they are not taken as the caller's.
            "Not implemented Error: Unimplemented type for cast",
            "Invalid type Error: Invalid Type [unknown]",
            "Unknown Type Error: x",
        ] {
            assert_eq!(classify(message).code(), "engine", "{message}");
        }
    }

    #[test]
    fn only_a_trailing_pointer_is_cut() {
        for (message, reason) in [
            (
                "Binder Error: no x\n\nLINE 1: SELECT x\n               ^",
                "Binder Error: no x",
            ),
            // DuckDB 2.0 underlines the whole token.
            (
                "Catalog Error: no t\n\nLINE 1: SELECT * FROM t\n                      ^",
                "Catalog Error: no t",
            ),
            (
                "Catalog Error: no tab\n\nLINE 1: SELECT * FROM tab\n                      ^^^",
                "Catalog Error: no tab",
            ),
            ("Binder Error: no x", "Binder Error: no x"),
            (
                "Conversion Error: 'a\nLINE 2: b' to INT32\n\nLINE 1: SELECT y\n       ^",
                "Conversion Error: 'a\nLINE 2: b' to INT32",
            ),
            // Not a pointer: no caret line after it, or no line number.
            (
                "Conversion Error: 'a\n\nLINE 2: b' to INT32",
                "Conversion Error: 'a\n\nLINE 2: b' to INT32",
            ),
            (
                "Conversion Error: 'a\n\nLINE x: b'\n ^",
                "Conversion Error: 'a\n\nLINE x: b'\n ^",
            ),
        ] {
            assert_eq!(without_pointer(message), reason, "{message:?}");
        }
    }

    /// Reviewed: only DuckDB's interrupt, after the watchdog fired, is a
    /// time-out or a cancel; an error the query met on its own stays what
    /// it was, even when the time ran out before the call returned.
    #[test]
    fn only_an_interrupt_after_the_watchdog_fired_is_a_time_out_or_a_cancel() {
        let limit = Budget {
            deadline: Instant::now(),
            limit: Duration::from_secs(3),
            cancel: None,
        };
        let interrupted = || Err(EngineError::Db(failure("INTERRUPT Error: Interrupted!")));
        let mistake = || {
            Err(EngineError::Invalid(
                "the query failed: Binder Error: x".into(),
            ))
        };
        let fault = || Err(EngineError::Db(failure("IO Error: disk")));
        let code = |r: Result<()>| r.map(|_| "ok").unwrap_or_else(|e| e.code());
        let message = |r: Result<()>| r.err().map(|e| e.to_string()).unwrap_or_default();

        assert!(
            message(timed(Stopped::TimeUp, &limit, interrupted())).contains("time limit of 3 s")
        );
        assert_eq!(
            code(timed(Stopped::TimeUp, &limit, interrupted())),
            "invalid"
        );
        assert_eq!(
            message(timed(Stopped::Cancelled, &limit, interrupted())),
            "invalid: cancelled"
        );
        assert!(message(timed(Stopped::TimeUp, &limit, mistake())).contains("Binder Error"));
        assert!(message(timed(Stopped::Cancelled, &limit, mistake())).contains("Binder Error"));
        assert_eq!(code(timed(Stopped::TimeUp, &limit, fault())), "engine");
        // Not fired: an interrupt is not ours to explain.
        assert_eq!(code(timed(Stopped::No, &limit, interrupted())), "engine");
        assert_eq!(code(timed(Stopped::TimeUp, &limit, Ok(()))), "ok");
        assert_eq!(code(timed(Stopped::Cancelled, &limit, Ok(()))), "ok");
    }

    /// How long a test waits for a watchdog to show what it did: far past
    /// any poll, so only a watchdog that never does it fails, however loaded
    /// the machine (final review Minor: these tests slept a fixed time and
    /// then asserted, which a loaded run could outlast).
    const SHOWN_WITHIN: Duration = Duration::from_secs(30);

    /// Waits until `stopped` says `want`, for at most `SHOWN_WITHIN`;
    /// whether it did.
    fn shows(stopped: &AtomicU8, want: Stopped) -> bool {
        let until = Instant::now() + SHOWN_WITHIN;
        while Instant::now() < until {
            if Stopped::from_u8(stopped.load(Ordering::SeqCst)) == want {
                return true;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        false
    }

    /// Reviewed: the time counts from when the call fixed its deadline, not
    /// from whenever the watchdog's thread first runs. A deadline a minute
    /// gone fires as soon as the thread looks, well inside `SHOWN_WITHIN`; a
    /// watchdog that counted the limit again from its own start would not.
    #[test]
    fn a_watchdog_counts_from_its_deadline() {
        let conn = Connection::open_in_memory().unwrap();
        std::thread::scope(|s| {
            let watchdog =
                Watchdog::start(s, &conn, Instant::now() - Duration::from_secs(60), None);
            assert!(
                shows(&watchdog.stopped, Stopped::TimeUp),
                "a passed deadline did not fire"
            );
            assert_eq!(watchdog.stop(), Stopped::TimeUp);
        });
    }

    /// A cancel flag set while the deadline is far off fires the watchdog
    /// within its poll, and says it was the cancel.
    #[test]
    fn a_watchdog_fires_on_its_cancel() {
        let conn = Connection::open_in_memory().unwrap();
        let cancel = AtomicBool::new(false);
        std::thread::scope(|s| {
            let watchdog = Watchdog::start(
                s,
                &conn,
                Instant::now() + Duration::from_secs(600),
                Some(&cancel),
            );
            std::thread::sleep(Duration::from_millis(100));
            assert_eq!(
                Stopped::from_u8(watchdog.stopped.load(Ordering::SeqCst)),
                Stopped::No
            );
            cancel.store(true, Ordering::SeqCst);
            assert!(
                shows(&watchdog.stopped, Stopped::Cancelled),
                "the cancel did not fire it"
            );
            assert_eq!(watchdog.stop(), Stopped::Cancelled);
        });
    }

    /// Reviewed: DuckDB does not stop a bind when interrupted, and a call
    /// binds the caller's SELECT twice (to name the columns, then to page
    /// it). When the first bind ran past the deadline, or the call was
    /// cancelled meanwhile, the second is not begun.
    #[test]
    fn no_page_is_begun_once_the_time_is_up_or_the_call_cancelled() {
        let cancel = AtomicBool::new(true);
        for (budget, says) in [
            (
                Budget {
                    deadline: Instant::now() - Duration::from_millis(1),
                    limit: Duration::from_secs(1),
                    cancel: None,
                },
                "time limit of 1 s",
            ),
            (
                Budget {
                    deadline: Instant::now() + Duration::from_secs(60),
                    limit: Duration::from_secs(60),
                    cancel: Some(&cancel),
                },
                "cancelled",
            ),
        ] {
            let conn = Connection::open_in_memory().unwrap();
            conn.execute_batch("CALL enable_logging('QueryLog');")
                .unwrap();
            let e = run_select(&conn, "SELECT 42 AS answer", 10, 0, &budget, Cells::Clipped)
                .unwrap_err();
            assert!(e.to_string().contains(says), "{e}");
            conn.execute_batch("CALL disable_logging();").unwrap();
            let ran: Vec<String> = conn
                .prepare("SELECT message FROM duckdb_logs WHERE type = 'QueryLog'")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .collect::<std::result::Result<_, _>>()
                .unwrap();
            assert!(ran.iter().any(|s| s.starts_with("DESCRIBE")), "{ran:#?}");
            assert!(!ran.iter().any(|s| s.contains("OFFSET")), "{ran:#?}");
        }
    }

    /// Reviewed: a watchdog that is dropped, as on a panic, stops its thread
    /// before it returns, so nothing interrupts a connection being closed.
    #[test]
    fn a_dropped_watchdog_stops_its_thread() {
        let conn = Connection::open_in_memory().unwrap();
        std::thread::scope(|s| {
            let watchdog =
                Watchdog::start(s, &conn, Instant::now() + Duration::from_millis(1), None);
            let finished = Arc::clone(&watchdog.finished);
            // Fired, and so interrupting the connection over and over.
            assert!(shows(&watchdog.stopped, Stopped::TimeUp));
            drop(watchdog);
            assert!(
                finished.load(Ordering::SeqCst),
                "dropping the watchdog left its thread running"
            );
        });
        drop(conn);
    }

    /// An engine query's cell is read whole up to `ENGINE_CELL_MAX`
    /// characters and refused past it, never cut; a caller's page cuts it.
    #[test]
    fn whole_cells_stop_at_their_ceiling() {
        let conn = Connection::open_in_memory().unwrap();
        let budget = Budget::new(Duration::from_secs(60), None);
        let at = |n: usize| format!("SELECT repeat('é', {n}) AS v");
        let whole = run_select(&conn, &at(ENGINE_CELL_MAX), 1, 0, &budget, Cells::Whole).unwrap();
        let cell = whole.rows[0][0].as_deref().unwrap();
        assert_eq!(cell.chars().count(), ENGINE_CELL_MAX);
        assert!(!whole.cells_clipped);
        let over = run_select(&conn, &at(ENGINE_CELL_MAX + 1), 1, 0, &budget, Cells::Whole);
        assert!(
            matches!(&over, Err(EngineError::Internal(m)) if m.contains("column v")),
            "{over:?}"
        );
        let page = run_select(
            &conn,
            &at(ENGINE_CELL_MAX + 1),
            1,
            0,
            &budget,
            Cells::Clipped,
        )
        .unwrap();
        assert!(page.cells_clipped);
        assert_eq!(
            page.rows[0][0].as_deref().unwrap().chars().count(),
            CELL_CAP
        );
    }
}
