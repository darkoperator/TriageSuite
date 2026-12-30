//! The case file: one DuckDB database holding the case tables (schema `ox`)
//! and every loaded source (schemas `src_<n>`).
//!
//! The file carries its own format number in `ox.meta`. A file written by a
//! newer build is refused rather than read, because reading a format this
//! build does not know is how annotations get silently misread.
//!
//! Format 1 is step 1's, format 2 step 2's, format 3 step 3's, format 4
//! step 4's. Opened to change it, an older case is upgraded in place to
//! format 6, `1 → 2 → 3 → 4 → 5 → 6` in one transaction
//! (`upgrade_to_current`); opened read-only, it is read as it is, and every
//! reader of a table a later format added answers that table's default
//! (`Case::format` tells them apart).

mod settings;

pub(crate) use settings::stored_zone;
pub use settings::{display_zone, set_display_zone};

use crate::actor::Actor;
use crate::error::{EngineError, Result};
use crate::time::now_iso;
use duckdb::{params, AccessMode, Config, Connection};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use triage_core::output::duckdb::sql::{quote_ident, quote_literal};

/// The case file format this build writes. It reads this one and every
/// earlier one (formats 1, 2, 3, 4, 5 and 6).
pub const CASE_FORMAT: u32 = 7;

/// The oldest case file format this build reads.
const OLDEST_FORMAT: u32 = 1;

/// The format that added saved views, run sessions, the case's settings
/// and its id. A reader of those answers their default on an older case
/// opened read-only.
pub(crate) const FORMAT_2: u32 = 2;

/// The format that added the case records (entries, evidence, hosts,
/// accounts, IOCs) and `ox.row_state`.
pub(crate) const FORMAT_3: u32 = 3;

/// The format that added the notebook (`ox.notebook_query`) and the
/// conversion counts (`ox.conversion_count`). A reader of those answers
/// their default on an older case opened read-only.
pub(crate) const FORMAT_4: u32 = 4;

/// The format that added the storage of the agent's review items: proposals
/// (`ox.proposal`), mark batches (`ox.agent_batch`, a mark's `batch_id`)
/// and the agent's reasons (`agent_reason` on entries and records). A
/// reader of those answers their default on an older case opened
/// read-only.
pub(crate) const FORMAT_5: u32 = 5;

/// The format whose `ox.row_state` reads a stored `malicious` mark as
/// `malicious_flagged`. No table changed: a case of an older format opened
/// read-only stores no `malicious` mark, so its view reads the same.
pub(crate) const FORMAT_6: u32 = 6;

/// The format that added the case data folder's Parquet files
/// (`ox.source_file`) and the `storage` of `ox.source_table`. Every source
/// of an older case is stored as a table.
pub(crate) const FORMAT_7: u32 = 7;

/// The DDL for a new case, format 7.
const SCHEMA: &str = include_str!("schema.sql");

/// The DDL that brings a format-1 case to format 2.
const UPGRADE_1_2: &str = include_str!("upgrade_1_2.sql");

/// The DDL that brings a format-2 case to format 3.
const UPGRADE_2_3: &str = include_str!("upgrade_2_3.sql");

/// The DDL that brings a format-3 case to format 4.
const UPGRADE_3_4: &str = include_str!("upgrade_3_4.sql");

/// The DDL that brings a format-4 case to format 5.
const UPGRADE_4_5: &str = include_str!("upgrade_4_5.sql");

/// The DDL that brings a format-5 case to format 6.
const UPGRADE_5_6: &str = include_str!("upgrade_5_6.sql");

/// The DDL that brings a format-6 case to format 7.
const UPGRADE_6_7: &str = include_str!("upgrade_6_7.sql");

/// The suffix a case file must carry, so that a case is recognisable as a
/// DuckDB database and `create` cannot be pointed at an unrelated file.
const SUFFIX: &str = ".duckdb";

/// An open case file: one connection to its database. Dropping it closes
/// the connection; the file and its lock are released when the last
/// connection to it (see `try_clone`) closes.
pub struct Case {
    path: PathBuf,
    conn: Connection,
    /// The file's format as it was opened: `CASE_FORMAT`, or an older one
    /// only for a case opened read-only.
    format: u32,
}

/// What `ox.meta` says about a case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseInfo {
    pub name: String,
    pub format: u32,
    pub created_by: String,
    pub created_at: String,
    pub path: PathBuf,
}

/// How much of the case file DuckDB uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaseSize {
    /// The file's size.
    pub bytes: u64,
    /// The part DuckDB freed (a removed source's tables, rewritten data)
    /// and keeps for reuse; the file never shrinks by itself.
    /// `Case::compact_to` writes a copy without it.
    pub free_bytes: u64,
}

/// What `Case::compact_to` wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactReport {
    pub path: PathBuf,
    pub bytes_before: u64,
    pub bytes_after: u64,
}

/// Refuse `path` for a new case file: it must end in `.duckdb` and must not
/// exist yet, and neither may its data folder (`data_dir_of`), which would
/// be another case's: a new case's first load would write over its files,
/// and its next read-write open remove the rest as orphans.
fn check_new_path(path: &Path) -> Result<()> {
    let has_suffix = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.len() > SUFFIX.len() && n.ends_with(SUFFIX));
    if !has_suffix {
        return Err(EngineError::Invalid(format!(
            "a case file name must end in {SUFFIX}: {}",
            path.display()
        )));
    }
    if entry_exists(path)? {
        return Err(EngineError::Invalid(format!(
            "{} already exists; a new case never overwrites a file",
            path.display()
        )));
    }
    let data = data_dir_of(path);
    if data.try_exists()? {
        return Err(EngineError::Invalid(format!(
            "{} already exists; a new case's data folder never overwrites one",
            data.display()
        )));
    }
    Ok(())
}

impl Case {
    /// Create a new case file at `path`, which must end in `.duckdb` and
    /// must not exist yet, nor its data folder (`data_dir`).
    pub fn create(path: &Path, name: &str, actor: &Actor) -> Result<Case> {
        check_new_path(path)?;
        Case::create_with(path, |conn| initialise(conn, name, actor), CASE_FORMAT)
    }

    /// A new case at `path` made by `ddl` and declared format 1, exactly as
    /// step 1 made one, and left open at format 1 to change: only the
    /// upgrade tests make one, to have a step 1 case to load, annotate and
    /// then upgrade. Every other way to open a format-1 case to change it
    /// upgrades it. Built only with feature `test-support`, which this
    /// crate's tests turn on through its dev-dependency on itself; no build
    /// of the app or the CLI has it.
    #[cfg(feature = "test-support")]
    pub fn create_at_format_1(path: &Path, ddl: &str, name: &str, actor: &Actor) -> Result<Case> {
        check_new_path(path)?;
        Case::create_with(
            path,
            |conn| {
                let tx = conn.transaction()?;
                tx.execute_batch(ddl)?;
                write_meta(&tx, name, OLDEST_FORMAT, actor)?;
                tx.commit()?;
                Ok(())
            },
            OLDEST_FORMAT,
        )
    }

    /// A new case at `path` as step 2 made one, format 2, and left open at
    /// format 2 to change: step 1's DDL, then `upgrade_1_2.sql` (which the
    /// upgrade tests prove makes what step 2's `schema.sql` made), the
    /// meta facts and a case id, and nothing of format 3. Only the upgrade
    /// tests make one, to have a step 2 case to load and then upgrade; the
    /// binary that wrote format 2 is gone. Built only with feature
    /// `test-support`, as `create_at_format_1` is.
    #[cfg(feature = "test-support")]
    pub fn create_at_format_2(path: &Path, name: &str, actor: &Actor) -> Result<Case> {
        const SCHEMA_V1: &str = include_str!("../../tests/fixtures/schema_v1.sql");
        check_new_path(path)?;
        Case::create_with(
            path,
            |conn| {
                let tx = conn.transaction()?;
                tx.execute_batch(SCHEMA_V1)?;
                tx.execute_batch(UPGRADE_1_2)?;
                write_meta(&tx, name, FORMAT_2, actor)?;
                tx.execute(
                    "INSERT INTO ox.meta (key, value) VALUES ('case_id', ?)",
                    params![new_case_id()?],
                )?;
                tx.commit()?;
                Ok(())
            },
            FORMAT_2,
        )
    }

    /// A new case at `path` as step 3 made one, format 3, and left open at
    /// format 3 to change: `create_at_format_2`'s case, then
    /// `upgrade_2_3.sql` (which the upgrade tests prove makes what step 3's
    /// `schema.sql` made), and nothing of format 4. Only the upgrade tests
    /// make one, to have a step 3 case to load and then upgrade. Built only
    /// with feature `test-support`, as `create_at_format_1` is.
    #[cfg(feature = "test-support")]
    pub fn create_at_format_3(path: &Path, name: &str, actor: &Actor) -> Result<Case> {
        const SCHEMA_V1: &str = include_str!("../../tests/fixtures/schema_v1.sql");
        check_new_path(path)?;
        Case::create_with(
            path,
            |conn| {
                let tx = conn.transaction()?;
                tx.execute_batch(SCHEMA_V1)?;
                tx.execute_batch(UPGRADE_1_2)?;
                tx.execute_batch(UPGRADE_2_3)?;
                write_meta(&tx, name, FORMAT_3, actor)?;
                tx.execute(
                    "INSERT INTO ox.meta (key, value) VALUES ('case_id', ?)",
                    params![new_case_id()?],
                )?;
                tx.commit()?;
                Ok(())
            },
            FORMAT_3,
        )
    }

    /// A new case at `path` as step 4 made one, format 4, and left open at
    /// format 4 to change: `create_at_format_3`'s case, then
    /// `upgrade_3_4.sql` (which the upgrade tests prove makes what step 4's
    /// `schema.sql` made), and nothing of format 5. Only the upgrade tests
    /// make one, to have a step 4 case to load and then upgrade. Built only
    /// with feature `test-support`, as `create_at_format_1` is.
    #[cfg(feature = "test-support")]
    pub fn create_at_format_4(path: &Path, name: &str, actor: &Actor) -> Result<Case> {
        const SCHEMA_V1: &str = include_str!("../../tests/fixtures/schema_v1.sql");
        check_new_path(path)?;
        Case::create_with(
            path,
            |conn| {
                let tx = conn.transaction()?;
                tx.execute_batch(SCHEMA_V1)?;
                tx.execute_batch(UPGRADE_1_2)?;
                tx.execute_batch(UPGRADE_2_3)?;
                tx.execute_batch(UPGRADE_3_4)?;
                write_meta(&tx, name, FORMAT_4, actor)?;
                tx.execute(
                    "INSERT INTO ox.meta (key, value) VALUES ('case_id', ?)",
                    params![new_case_id()?],
                )?;
                tx.commit()?;
                Ok(())
            },
            FORMAT_4,
        )
    }

    /// A new case at `path` as format 5 made one, left open at format 5 to
    /// change: `create_at_format_4`'s case, then `upgrade_4_5.sql` (which
    /// the upgrade tests prove makes what format 5's `schema.sql` made), and
    /// nothing of format 6. Only the upgrade tests make one, to have a
    /// format-5 case to load and then upgrade. Built only with feature
    /// `test-support`, as `create_at_format_1` is.
    #[cfg(feature = "test-support")]
    pub fn create_at_format_5(path: &Path, name: &str, actor: &Actor) -> Result<Case> {
        const SCHEMA_V1: &str = include_str!("../../tests/fixtures/schema_v1.sql");
        check_new_path(path)?;
        Case::create_with(
            path,
            |conn| {
                let tx = conn.transaction()?;
                tx.execute_batch(SCHEMA_V1)?;
                tx.execute_batch(UPGRADE_1_2)?;
                tx.execute_batch(UPGRADE_2_3)?;
                tx.execute_batch(UPGRADE_3_4)?;
                tx.execute_batch(UPGRADE_4_5)?;
                write_meta(&tx, name, FORMAT_5, actor)?;
                tx.execute(
                    "INSERT INTO ox.meta (key, value) VALUES ('case_id', ?)",
                    params![new_case_id()?],
                )?;
                tx.commit()?;
                Ok(())
            },
            FORMAT_5,
        )
    }

    /// A new case at `path` as step 6 made one, format 6, left open at
    /// format 6: `create_at_format_5`'s case, then `upgrade_5_6.sql`. Only
    /// the upgrade tests make one. Built only with feature `test-support`.
    #[cfg(feature = "test-support")]
    pub fn create_at_format_6(path: &Path, name: &str, actor: &Actor) -> Result<Case> {
        const SCHEMA_V1: &str = include_str!("../../tests/fixtures/schema_v1.sql");
        check_new_path(path)?;
        Case::create_with(
            path,
            |conn| {
                let tx = conn.transaction()?;
                tx.execute_batch(SCHEMA_V1)?;
                tx.execute_batch(UPGRADE_1_2)?;
                tx.execute_batch(UPGRADE_2_3)?;
                tx.execute_batch(UPGRADE_3_4)?;
                tx.execute_batch(UPGRADE_4_5)?;
                tx.execute_batch(UPGRADE_5_6)?;
                write_meta(&tx, name, FORMAT_6, actor)?;
                tx.execute(
                    "INSERT INTO ox.meta (key, value) VALUES ('case_id', ?)",
                    params![new_case_id()?],
                )?;
                tx.commit()?;
                Ok(())
            },
            FORMAT_6,
        )
    }

    fn create_with(
        path: &Path,
        make: impl FnOnce(&mut Connection) -> Result<()>,
        format: u32,
    ) -> Result<Case> {
        let mut conn = connect(path, AccessMode::ReadWrite)?;
        match make(&mut conn) {
            Ok(()) => Ok(Case {
                path: path.to_path_buf(),
                conn,
                format,
            }),
            Err(e) => {
                // A half-written case is worse than none: it would open later
                // and look like a case with no history. The file did not
                // exist before this call, so removing it destroys nothing.
                drop(conn);
                let _ = std::fs::remove_file(path);
                let _ = std::fs::remove_file(wal_path(path));
                Err(e)
            }
        }
    }

    /// Open an existing case file to change it. The file is held to this
    /// process alone: `CaseLocked` when any other process has it open, and
    /// for any other process until this one lets go.
    ///
    /// An older case is upgraded to format 6 first, in place and in one
    /// transaction (`upgrade_to_current`): each step's tables, a new
    /// `case_id` for a format-1 case, the sessions of each run still in the
    /// case that has none (read again from where the run is, best effort),
    /// the conversion counts of every source not removed, and a
    /// `case_upgrade` history row per step. When any of it fails,
    /// none of it is kept, the file is at the format it had, and the error
    /// is returned.
    ///
    /// The upgrade's history rows name the analyst the operating system
    /// user stands for, as the CLI's default actor does; `open_by` names
    /// the analyst who opens it.
    pub fn open(path: &Path) -> Result<Case> {
        Case::open_by(path, &os_analyst())
    }

    /// `open`, for a change `actor` is about to make. An agent may never
    /// upgrade the case (spec rule: every decision is the analyst's), so a
    /// case of an older format opened by an agent is `Refused` once its
    /// format is read, before anything is written: it stays at its format
    /// until an analyst opens it. An analyst's open is `open`'s, with the
    /// upgrade's history rows recorded under `actor`.
    pub fn open_by(path: &Path, actor: &Actor) -> Result<Case> {
        if !actor.is_agent() {
            return Case::open_as(path, AccessMode::ReadWrite, Some(actor));
        }
        let case = Case::open_as(path, AccessMode::ReadWrite, None)?;
        if case.format < CASE_FORMAT {
            return Err(EngineError::Refused(format!(
                "this case is format {}, and only an upgrade to format {CASE_FORMAT} lets it \
                 change; an agent may not upgrade the case: an analyst must open it to upgrade it",
                case.format
            )));
        }
        Ok(case)
    }

    /// Open an existing case file for reading only, which is how any number
    /// of processes may have it open at once. `CaseLocked` only while a
    /// process has it open to change it. A call that changes the case fails
    /// on a case opened this way. An older case is read as it is: what a
    /// later format added reads as its default (`format` says which it is).
    pub fn open_read_only(path: &Path) -> Result<Case> {
        Case::open_as(path, AccessMode::ReadOnly, None)
    }

    /// Open `path` in `mode`; an older case is upgraded, its history rows
    /// recorded under `upgrade_by`, only when one is given.
    fn open_as(path: &Path, mode: AccessMode, upgrade_by: Option<&Actor>) -> Result<Case> {
        if !path.try_exists()? {
            return Err(EngineError::NotFound(format!(
                "no case file at {}",
                path.display()
            )));
        }
        let writable = mode == AccessMode::ReadWrite;
        let mut conn = connect(path, mode)?;
        let mut format = check_format(&conn, path)?;
        if let Some(by) = upgrade_by.filter(|_| format < CASE_FORMAT) {
            upgrade_to_current(&mut conn, format, by)?;
            format = CASE_FORMAT;
        }
        if writable {
            remove_orphan_source_folders(&conn, &data_dir_of(path))?;
        }
        if format >= FORMAT_7 {
            repoint_source_views(&mut conn, &data_dir_of(path), writable)?;
        }
        if writable && format >= FORMAT_7 {
            seal_source_folders(&conn, &data_dir_of(path))?;
        }
        Ok(Case {
            path: path.to_path_buf(),
            conn,
            format,
        })
    }

    /// A second connection to this case's database, in this process: it
    /// sees everything committed through any connection to it, and runs its
    /// own statements, on its own thread if need be, beside this one's.
    /// The clone of a case opened read-only is read-only. The file stays
    /// open, and its lock held, until the last connection to it closes.
    pub fn try_clone(&self) -> Result<Case> {
        Ok(Case {
            path: self.path.clone(),
            conn: self.conn.try_clone()?,
            format: self.format,
        })
    }

    /// A handle that interrupts the statement this connection is running,
    /// from any thread; it fails with DuckDB's interrupt error. DuckDB
    /// clears an interrupt when the next statement starts, so one that
    /// lands between statements is lost: a caller that must stop a call
    /// interrupts again until the call returns. A handle outliving its
    /// connection does nothing.
    pub fn interrupt_handle(&self) -> Arc<duckdb::InterruptHandle> {
        self.conn.interrupt_handle()
    }

    /// The case data folder: the case file's name without `.duckdb`, plus
    /// `.data`, in the case file's folder (`X.duckdb` has `X.data`; a path
    /// without the suffix gets `.data` appended to its whole file name). It
    /// is made when something first writes into it, so it may not exist.
    pub fn data_dir(&self) -> PathBuf {
        data_dir_of(&self.path)
    }

    /// The case file's format: `CASE_FORMAT`, except for an older case
    /// opened read-only, which keeps its own.
    pub fn format(&self) -> u32 {
        self.format
    }

    /// The case's id, 32 lowercase hex digits made when the case was
    /// created (or upgraded) and fixed from then on; empty for a format-1
    /// case opened read-only, which has none.
    pub fn case_id(&self) -> Result<String> {
        if self.format < FORMAT_2 {
            return Ok(String::new());
        }
        let id: Option<String> = self
            .conn()
            .query_row("SELECT value FROM ox.meta WHERE key = 'case_id'", [], |r| {
                r.get(0)
            })
            .map(Some)
            .or_else(|e| match e {
                duckdb::Error::QueryReturnedNoRows => Ok(None),
                other => Err(other),
            })?;
        match id {
            Some(id) if is_case_id(&id) => Ok(id),
            Some(id) => Err(EngineError::Internal(format!(
                "the case's case_id is not 32 lowercase hex digits: {id:?}"
            ))),
            None => Err(EngineError::Internal(
                "the case has no case_id in ox.meta".to_string(),
            )),
        }
    }

    /// The case's name, format and creation record.
    pub fn info(&self) -> Result<CaseInfo> {
        let get = |key: &str| -> Result<String> {
            self.conn()
                .query_row(
                    "SELECT value FROM ox.meta WHERE key = ?",
                    params![key],
                    |r| r.get(0),
                )
                .map_err(|e| match e {
                    // Opening checked the format; a case the engine made
                    // has every key.
                    duckdb::Error::QueryReturnedNoRows => {
                        EngineError::Internal(format!("the case has no {key} in ox.meta"))
                    }
                    other => other.into(),
                })
        };
        Ok(CaseInfo {
            name: get("name")?,
            format: parse_format(&get("format")?, &self.path)?,
            created_by: get("created_by")?,
            created_at: get("created_at")?,
            path: self.path.clone(),
        })
    }

    /// The file's size and the part of it DuckDB holds free.
    pub fn size(&self) -> Result<CaseSize> {
        let (block_size, free_blocks): (i64, i64) = self.conn().query_row(
            "SELECT block_size, free_blocks FROM pragma_database_size() \
             WHERE database_name = current_database()",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let free = u64::try_from(block_size.saturating_mul(free_blocks)).unwrap_or(0);
        let bytes = std::fs::metadata(&self.path)?.len();
        Ok(CaseSize {
            bytes,
            free_bytes: free.min(bytes),
        })
    }

    /// Write a copy of the case to `out`, a new `.duckdb` file, without the
    /// space DuckDB holds free in this one. Everything is copied as it is:
    /// sources, annotations, history and the id sequences, so the copy
    /// carries on where the case was and never hands out an id it gave
    /// before. This case's content is left as it is; as when any command
    /// that opened it to change it closes, a log it had pending may be
    /// folded into its file.
    ///
    /// Beside the case, nothing that exists when the call starts is written
    /// over or removed, and `out` is never replaced. The copy is made in a working directory
    /// this call creates beside `out` (creating a directory fails when it
    /// exists), checked, and then linked to `out`, which fails rather than
    /// replace a file that appeared there meanwhile. Cleanup removes the
    /// copy and its log by name, then the directory, and stops at anything
    /// else in it; when it cannot finish, the error names the directory.
    ///
    /// The case's Parquet sources' files are copied into the copy's own data
    /// folder (`data_dir`), which must not exist yet, and the copy is then
    /// opened read-write once so that its views read them there.
    ///
    /// The directory of `out` is the analyst's own, and is trusted while
    /// the call runs: another process writing into the new working
    /// directory, or a log beside `out`, during those seconds is not
    /// defended against.
    pub fn compact_to(&self, out: &Path) -> Result<CompactReport> {
        // Refuses an existing data folder of `out` too.
        check_new_path(out)?;
        let out_data = data_dir_of(out);
        let parquet = parquet_source_ids(self.conn())?;
        // DuckDB is handed the path as text, so it must be the exact path.
        if out.to_str().is_none() {
            return Err(EngineError::Invalid(format!(
                "{} is not valid Unicode, so DuckDB cannot be given it exactly",
                out.display()
            )));
        }
        refuse_wal(out)?;
        // The copy is opened at `out` from then on, its log beside it.
        refuse_too_long_for_duckdb(&wal_path(out))?;
        let parent = match out.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        // Short, since DuckDB is given this path and not `out`.
        let tag = (nanos ^ u128::from(std::process::id())) & 0xffff_ffff;
        let staging = parent.join(format!(".oxc-{tag:08x}"));
        let copy = staging.join("c.duckdb");
        refuse_too_long_for_duckdb(&wal_path(&copy))?;
        std::fs::create_dir(&staging)?;
        let result = self.copy_into(&copy).and_then(|()| publish_new(&copy, out));
        if let Err(cleanup) = remove_staging(&staging, &copy) {
            let left = format!(
                "the working copy at {} could not be removed ({cleanup}); remove it",
                staging.display()
            );
            return Err(match result {
                Err(e) => EngineError::Io(std::io::Error::other(format!("{e}; {left}"))),
                Ok(()) => EngineError::Io(std::io::Error::other(format!(
                    "{} was written, but {left}",
                    out.display()
                ))),
            });
        }
        result?;
        // The published name, which this call just created, opens as a
        // case; one with Parquet sources is opened read-write, once its
        // files are beside it, which points its views at them.
        let opened = if parquet.is_empty() {
            Case::open_read_only(out).map(drop)
        } else {
            copy_source_folders(&self.data_dir(), &out_data, &parquet)
                .and_then(|()| Case::open(out).map(drop))
        };
        if let Err(e) = opened {
            let _ = remove_data_folder(&out_data);
            return Err(match std::fs::remove_file(out) {
                Ok(()) => e,
                Err(left) => EngineError::Io(std::io::Error::other(format!(
                    "{e}; and {} could not be removed ({left}); remove it",
                    out.display()
                ))),
            });
        }
        Ok(CompactReport {
            path: out.to_path_buf(),
            bytes_before: std::fs::metadata(&self.path)?.len(),
            bytes_after: std::fs::metadata(out)?.len(),
        })
    }

    /// Copy the whole case into `copy`, a path in a directory only this call
    /// uses, and check the copy opens as a case.
    fn copy_into(&self, copy: &Path) -> Result<()> {
        // `out` was checked to be Unicode, and the rest of the path is ours.
        let target = copy.to_str().ok_or_else(|| {
            EngineError::Invalid(format!("{} is not valid Unicode", copy.display()))
        })?;
        let conn = self.conn();
        let current: String = conn.query_row("SELECT current_database()", [], |r| r.get(0))?;
        // DuckDB compares names without regard to case.
        let alias = if current.eq_ignore_ascii_case("ox_compact") {
            "ox_compact_copy"
        } else {
            "ox_compact"
        };
        let copied = conn
            .execute_batch(&format!(
                "ATTACH {target} AS {alias}; \
                 COPY FROM DATABASE {from} TO {alias};",
                target = quote_literal(target),
                alias = quote_ident(alias),
                from = quote_ident(&current),
            ))
            .map_err(EngineError::from);
        // Detached whether or not the copy worked, so the file is closed
        // before it is checked or its directory removed.
        let detached = conn
            .execute_batch(&format!(
                "DETACH DATABASE IF EXISTS {};",
                quote_ident(alias)
            ))
            .map_err(EngineError::from);
        copied.and(detached)?;
        // A case file: its views of Parquet sources still name this case's
        // data folder, and are pointed at the copy's by `compact_to`.
        check_format(&connect(copy, AccessMode::ReadOnly)?, copy)?;
        // Detaching checkpoints the copy; a log left over would be lost when
        // the file alone is published.
        refuse_wal(copy)
    }

    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Mutable access, which a transaction needs.
    pub(crate) fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The first column of the first row of `sql`, for integration tests.
    #[doc(hidden)]
    pub fn scalar_i64(&self, sql: &str) -> Result<i64> {
        Ok(self.conn().query_row(sql, [], |r| r.get(0))?)
    }

    /// The first column of the first row of `sql` as text, for integration
    /// tests that compare stored text (a snapshot, a history row) exactly.
    #[doc(hidden)]
    pub fn scalar_text(&self, sql: &str) -> Result<Option<String>> {
        Ok(self.conn().query_row(sql, [], |r| r.get(0))?)
    }

    /// `scalar_i64` with bound parameters, for integration tests that run a
    /// compiled fragment before the query API exists to run it for them.
    #[doc(hidden)]
    pub fn scalar_i64_with(&self, sql: &str, params: &[duckdb::types::Value]) -> Result<i64> {
        Ok(self
            .conn()
            .query_row(sql, duckdb::params_from_iter(params), |r| r.get(0))?)
    }

    /// Run `call` and return, with its result, the SQL of every statement
    /// the case's database ran meanwhile, for integration tests that pin how
    /// many statements a call costs. DuckDB's own query log does the
    /// counting, so a statement run on any connection to the case is seen.
    #[doc(hidden)]
    pub fn statements_during<T>(&self, call: impl FnOnce() -> T) -> Result<(T, Vec<String>)> {
        self.start_query_log()?;
        let out = call();
        Ok((out, self.stop_query_log()?))
    }

    /// `statements_during` for a call that changes the case.
    #[doc(hidden)]
    pub fn statements_during_mut<T>(
        &mut self,
        call: impl FnOnce(&mut Case) -> T,
    ) -> Result<(T, Vec<String>)> {
        self.start_query_log()?;
        let out = call(self);
        Ok((out, self.stop_query_log()?))
    }

    fn start_query_log(&self) -> Result<()> {
        self.conn()
            .execute_batch("CALL truncate_duckdb_logs(); CALL enable_logging('QueryLog');")?;
        Ok(())
    }

    /// Stop the query log and return the statements it holds, each once,
    /// the stop itself left out.
    ///
    /// DuckDB 2.0 runs a prepare as a query of its own
    /// (`ClientContext::PrepareInternal` runs a `PREPARE`), so a prepared
    /// statement is logged twice, the prepare and then its execution, with
    /// the same text and nothing else to tell them apart. An entry the same
    /// as the one before it on its connection, when that one has not
    /// already been paired, is taken to be that one's execution and counted
    /// with it. A prepared statement run again straight after its first run
    /// is then counted once per two runs; the engine prepares afresh for
    /// each run (`Connection::execute`, `query_row`), so that is rare, and a
    /// statement run once per row still shows as growing with the rows.
    fn stop_query_log(&self) -> Result<Vec<String>> {
        const STOP: &str = "CALL disable_logging()";
        self.conn().execute_batch(STOP)?;
        let logged: Vec<(Option<i64>, Option<String>)> = self
            .conn()
            .prepare("SELECT connection_id, message FROM duckdb_logs WHERE type = 'QueryLog'")?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<std::result::Result<_, _>>()?;
        // Per connection: the last statement kept, and whether it is paired.
        let mut last: std::collections::HashMap<Option<i64>, (Option<String>, bool)> =
            std::collections::HashMap::new();
        let mut statements = Vec::new();
        for (connection, sql) in logged {
            if sql.as_deref().is_some_and(|sql| sql.trim() == STOP) {
                continue;
            }
            let previous = last.entry(connection).or_insert((None, true));
            if !previous.1 && previous.0 == sql {
                previous.1 = true;
                continue;
            }
            *previous = (sql.clone(), false);
            statements.push(sql.unwrap_or_default());
        }
        Ok(statements)
    }
}

fn initialise(conn: &mut Connection, name: &str, actor: &Actor) -> Result<()> {
    let tx = conn.transaction()?;
    tx.execute_batch(SCHEMA)?;
    write_meta(&tx, name, CASE_FORMAT, actor)?;
    tx.execute(
        "INSERT INTO ox.meta (key, value) VALUES ('case_id', ?)",
        params![new_case_id()?],
    )?;
    tx.commit()?;
    Ok(())
}

/// The facts every case's `ox.meta` has had since format 1.
fn write_meta(conn: &Connection, name: &str, format: u32, actor: &Actor) -> Result<()> {
    let format = format.to_string();
    let created_by = actor.label();
    let created_at = now_iso();
    for (key, value) in [
        ("name", name),
        ("format", format.as_str()),
        ("created_by", created_by.as_str()),
        ("created_at", created_at.as_str()),
    ] {
        conn.execute(
            "INSERT INTO ox.meta (key, value) VALUES (?, ?)",
            params![key, value],
        )?;
    }
    Ok(())
}

/// A new case id: 128 bits from the operating system's random source, as
/// 32 lowercase hex digits. Random rather than derived from the path or the
/// time, so that a copy of a case keeps its id and two cases never share one.
fn new_case_id() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|e| {
        EngineError::Io(std::io::Error::other(format!(
            "the operating system's random source failed: {e}"
        )))
    })?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// The analyst the operating system user stands for, as the CLI's default
/// actor is.
fn os_analyst() -> Actor {
    let user = std::env::var(if cfg!(windows) { "USERNAME" } else { "USER" }).unwrap_or_default();
    Actor::from_os_user(&user)
}

/// Whether `id` has the shape of a case id (`Case::case_id`): 32 lowercase
/// hex digits.
pub fn is_case_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Bring the case on `conn`, at format `from`, to `CASE_FORMAT` in one
/// transaction, a step at a time: `upgrade_from_1`, `upgrade_from_2`,
/// `upgrade_from_3`, `upgrade_from_4`, `upgrade_from_5`, then `upgrade_from_6`. Any failure
/// rolls all of it back, so the file is left at `from`.
///
/// The history rows name `actor`, the analyst who opened the case.
fn upgrade_to_current(conn: &mut Connection, from: u32, actor: &Actor) -> Result<()> {
    let by = actor.label();
    let tx = conn.transaction()?;
    let mut format = from;
    if format == OLDEST_FORMAT {
        upgrade_from_1(&tx, &by)?;
        format = FORMAT_2;
    }
    if format == FORMAT_2 {
        upgrade_from_2(&tx, &by)?;
        format = FORMAT_3;
    }
    if format == FORMAT_3 {
        upgrade_from_3(&tx, &by)?;
        format = FORMAT_4;
    }
    if format == FORMAT_4 {
        upgrade_from_4(&tx, &by)?;
        format = FORMAT_5;
    }
    if format == FORMAT_5 {
        upgrade_from_5(&tx, &by)?;
        format = FORMAT_6;
    }
    if format == FORMAT_6 {
        upgrade_from_6(&tx, &by)?;
        format = FORMAT_7;
    }
    if format != CASE_FORMAT {
        return Err(EngineError::Internal(format!(
            "no upgrade from case format {from} to {CASE_FORMAT}"
        )));
    }
    tx.commit()?;
    Ok(())
}

/// The `1 → 2` step, in the caller's transaction: the format-2 tables
/// (`upgrade_1_2.sql`), a new `case_id`, the format, and a `case_upgrade`
/// history row. The runs' sessions are left to `upgrade_from_2`, which
/// always follows in the same transaction and reads them for every run
/// that has none.
fn upgrade_from_1(conn: &Connection, by: &str) -> Result<()> {
    conn.execute_batch(UPGRADE_1_2)?;
    conn.execute(
        "INSERT INTO ox.meta (key, value) VALUES ('case_id', ?)",
        params![new_case_id()?],
    )?;
    finish_step(conn, OLDEST_FORMAT, FORMAT_2, by)
}

/// The `2 → 3` step, in the caller's transaction: the case records' tables
/// and the `ox.row_state` view (`upgrade_2_3.sql`), the sessions of each
/// run that has none, read again from where the run is (cases upgraded to
/// format 2 before `9a0dd89` lost theirs), the format, and a
/// `case_upgrade` history row.
fn upgrade_from_2(conn: &Connection, by: &str) -> Result<()> {
    conn.execute_batch(UPGRADE_2_3)?;
    crate::load::backfill_sessions(conn)?;
    finish_step(conn, FORMAT_2, FORMAT_3, by)
}

/// The `3 → 4` step, in the caller's transaction: the notebook and the
/// conversion counts' tables (`upgrade_3_4.sql`), the counts of every
/// source not removed (one scan per source table), the format, and a
/// `case_upgrade` history row.
fn upgrade_from_3(conn: &Connection, by: &str) -> Result<()> {
    conn.execute_batch(UPGRADE_3_4)?;
    crate::load::count_every_source(conn)?;
    finish_step(conn, FORMAT_3, FORMAT_4, by)
}

/// The `4 → 5` step, in the caller's transaction: the agent's review items'
/// tables and columns (`upgrade_4_5.sql`), the format, and a `case_upgrade`
/// history row. Every mark, entry and record already in the case was made
/// before batches and reasons were kept: it gets no batch and no reason
/// (the new columns are NULL), and no proposal or batch is made.
fn upgrade_from_4(conn: &Connection, by: &str) -> Result<()> {
    conn.execute_batch(UPGRADE_4_5)?;
    finish_step(conn, FORMAT_4, FORMAT_5, by)
}

/// The `5 → 6` step, in the caller's transaction: `ox.row_state` made again
/// to read a stored `malicious` mark as `malicious_flagged`
/// (`upgrade_5_6.sql`), the format, and a `case_upgrade` history row. No
/// stored mark changes: a format-5 case holds only `suspicious` marks,
/// which read as they did.
fn upgrade_from_5(conn: &Connection, by: &str) -> Result<()> {
    conn.execute_batch(UPGRADE_5_6)?;
    finish_step(conn, FORMAT_5, FORMAT_6, by)
}

/// The `6 → 7` step, in the caller's transaction: the `storage` of
/// `ox.source_table` and `ox.source_file` (`upgrade_6_7.sql`), the format,
/// and a `case_upgrade` history row. Every source already in the case keeps
/// its tables: its `storage` is `table`, and it has no file.
fn upgrade_from_6(conn: &Connection, by: &str) -> Result<()> {
    conn.execute_batch(UPGRADE_6_7)?;
    finish_step(conn, FORMAT_6, FORMAT_7, by)
}

/// The case data folder of the case file at `path`: see `Case::data_dir`.
pub(crate) fn data_dir_of(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    let stem_len = name
        .to_str()
        .and_then(|n| n.strip_suffix(SUFFIX))
        .map(str::len);
    if let Some(len) = stem_len {
        let mut stem = name.to_string_lossy().into_owned();
        stem.truncate(len);
        name = stem.into();
    }
    name.push(".data");
    path.with_file_name(name)
}

/// Make the Parquet sources' views read from `data_dir` when they were made
/// for another folder: the case moved, with its data folder beside it. Done
/// in one transaction, which a read-only open cannot run, so one that would
/// need it is refused with what to do. A case without a Parquet source, or
/// opened where its views were made, is left as it is.
fn repoint_source_views(conn: &mut Connection, data_dir: &Path, writable: bool) -> Result<()> {
    if !crate::load::parquet::views_stale(conn, data_dir)? {
        return Ok(());
    }
    if !writable {
        return Err(EngineError::Invalid(
            "this case was moved; open it once read-write to re-point its data folder".to_string(),
        ));
    }
    if !data_dir.is_dir() {
        return Err(EngineError::Invalid(format!(
            "this case's data folder is not at {}; a case is moved or copied together \
             with its data folder, which holds its runs' rows",
            std::path::absolute(data_dir)?.display()
        )));
    }
    let tx = conn.transaction()?;
    crate::load::parquet::rebuild_source_views(&tx, data_dir)?;
    tx.commit()?;
    Ok(())
}

/// The ids of the sources still in the case that keep a relation as
/// Parquet, each once, ascending.
fn parquet_source_ids(conn: &Connection) -> Result<Vec<i64>> {
    if !crate::load::parquet::has_storage(conn)? {
        return Ok(Vec::new());
    }
    Ok(conn
        .prepare(
            "SELECT DISTINCT st.source_id FROM ox.source_table st \
             JOIN ox.source s ON s.id = st.source_id \
             WHERE st.storage = 'parquet' AND NOT s.removed ORDER BY st.source_id",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<std::result::Result<_, _>>()?)
}

/// Seal the folder of each source still in the case that keeps a relation
/// as Parquet (`parquet::seal_source_folder`): a folder copied or restored
/// without its files' read-only marks gets them back at the next
/// read-write open. Best effort, as the SQL tab refuses to read a file
/// that is not sealed; a folder that is not there has nothing to seal.
fn seal_source_folders(conn: &Connection, data_dir: &Path) -> Result<()> {
    for id in parquet_source_ids(conn)? {
        let _ = crate::load::parquet::seal_source_folder(&data_dir.join(format!("src_{id}")));
    }
    Ok(())
}

/// Delete the data folder `data_dir` and every source folder in it,
/// sealed or not.
fn remove_data_folder(data_dir: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(data_dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            crate::load::parquet::unseal_source_folder(&entry.path())?;
        }
    }
    std::fs::remove_dir_all(data_dir)
}

/// Copy the folder `src_<id>` of each of `ids` from data folder `from` into
/// data folder `to`, creating it.
fn copy_source_folders(from: &Path, to: &Path, ids: &[i64]) -> Result<()> {
    for id in ids {
        let name = format!("src_{id}");
        let target = to.join(&name);
        std::fs::create_dir_all(&target)?;
        for entry in std::fs::read_dir(from.join(&name))? {
            let entry = entry?;
            std::fs::copy(entry.path(), target.join(entry.file_name()))?;
        }
    }
    Ok(())
}

/// Remove each `src_<n>` folder of the data folder whose `n` is no live
/// source of the case: what a load that crashed left behind, since a load's
/// source row is committed only with all its files written, and what a
/// removal left when it could not delete its source's files (or stopped
/// between its commit and the delete). Best effort: a folder that
/// cannot be removed stays for the next open. Only a read-write open calls
/// this, so a read-only open writes nothing.
fn remove_orphan_source_folders(conn: &Connection, data_dir: &Path) -> Result<()> {
    let Ok(entries) = std::fs::read_dir(data_dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(id) = name
            .to_str()
            .and_then(|n| n.strip_prefix("src_"))
            .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|n| n.parse::<i64>().ok())
        else {
            continue;
        };
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let known: i64 = conn.query_row(
            "SELECT count(*) FROM ox.source WHERE id = ? AND NOT removed",
            params![id],
            |r| r.get(0),
        )?;
        if known == 0 {
            let _ = crate::load::parquet::delete_source_folder(&entry.path());
        }
    }
    Ok(())
}

/// End an upgrade step: the format moves from `from` to `to`, and a
/// `case_upgrade` history row by `by`, on the case's id, says so.
fn finish_step(conn: &Connection, from: u32, to: u32, by: &str) -> Result<()> {
    let changed = conn.execute(
        "UPDATE ox.meta SET value = ? WHERE key = 'format' AND value = ?",
        params![to.to_string(), from.to_string()],
    )?;
    if changed != 1 {
        return Err(EngineError::Internal(format!(
            "the case's format changed while it was upgraded ({changed} rows)"
        )));
    }
    let id: String =
        conn.query_row("SELECT value FROM ox.meta WHERE key = 'case_id'", [], |r| {
            r.get(0)
        })?;
    conn.execute(
        "INSERT INTO ox.history \
         (id, \"at\", \"by\", target_kind, target_id, action, before_json, after_json) \
         VALUES (nextval('ox.history_seq'), ?, ?, 'case', ?, 'case_upgrade', ?, ?)",
        params![
            now_iso(),
            by,
            id,
            serde_json::json!({ "format": from }).to_string(),
            serde_json::json!({ "format": to }).to_string()
        ],
    )?;
    Ok(())
}

/// The most memory a case's instance may use, in bytes: its loads, the
/// grid's reads and the analyst's SQL in the app (`query_sql_on`) together.
/// DuckDB's default is 80% of physical memory, which lets one runaway query
/// take most of the machine from everything else the analyst runs. The
/// limit in force is the smaller of this cap and DuckDB's own default
/// (`bounded`), so on a machine with little memory it is never looser than
/// DuckDB would be. 8 GiB holds a load of the largest runs seen and a busy
/// grid; what needs more spills to disk (`CASE_SPILL_MAX`) or, for a query,
/// fails `invalid` asking for less.
///
/// Re-tested on DuckDB 2.0.1 (2026-12-21) on a Parquet-backed copy of the
/// largest run, to see whether the cap could become an analyst setting with
/// a 2 GiB floor. With the default Windows heap the 2 GiB load crashed the
/// process (access violation, no error) as 1.5 did. With the Segment Heap
/// manifest the 2 GiB load finished, but a page sorted at row 1,000,000
/// failed with DuckDB's raw "Out of Memory Error" (code `engine`), not this
/// crate's out-of-memory message, which only the SQL path gives. 4 GiB
/// finished every step. The cap stays a constant: a setting needs every
/// path to fail with the message first. The process's peak working set
/// passed the cap at both values (2.3 GB at 2 GiB, 4.4 GB at 4 GiB).
pub const CASE_MEMORY_LIMIT: u64 = 8 << 30;

/// The most a case's instance may write to its temporary directory, in
/// bytes. The directory is DuckDB's own beside the case file
/// (`<case>.data/tmp`), never the evidence. Loads spill there when a run's
/// tables do not fit in memory, so spilling stays allowed. DuckDB's default
/// is 90% of the disk free when it first spills, which a runaway query
/// could fill; 100 GiB is several times the largest run loaded so far. The
/// limit in force is the smaller of this cap and DuckDB's default when
/// DuckDB states one in bytes; until its first spill it states only "90%
/// of available disk space", and then the cap is set (the residual is in
/// `bounded`'s doc).
pub const CASE_SPILL_MAX: u64 = 100 << 30;

/// The instance settings every open of a case sets, read-write and
/// read-only alike: no extension is installed or loaded on demand, and no
/// community extension at all. The app runs the analyst's SQL on the case's
/// own instance (`query_sql_on`), whose external access stays on because
/// loading reads CSV files; with these off, no query can bring in code that
/// reaches the network or a file the engine's own functions do not.
const INSTANCE_SETTINGS: [(&str, &str); 3] = [
    ("autoinstall_known_extensions", "false"),
    ("autoload_known_extensions", "false"),
    ("allow_community_extensions", "false"),
];

/// The resource bounds every open sets once the instance is open (ruling
/// R-4a), each to the smaller of its cap and DuckDB's own default.
const RESOURCE_BOUNDS: [(&str, u64); 2] = [
    ("memory_limit", CASE_MEMORY_LIMIT),
    ("max_temp_directory_size", CASE_SPILL_MAX),
];

/// The zone DuckDB renders and reads a `TIMESTAMPTZ` in on every
/// connection the engine opens, the case's (`connect`) and the locked
/// query instance's alike.
///
/// DuckDB 1.x without ICU had only UTC. DuckDB 2.0 compiles ICU in
/// (`bundled-icu`), and ICU's `TimeZone` defaults to the machine's own
/// zone, so the same case would read differently on another machine:
/// `CAST(TIMESTAMPTZ '2024-01-15 12:00:00+00' AS VARCHAR)` was
/// `2024-01-15 08:00:00-04` on a machine in La Paz. The engine's times
/// are UTC text, rendered in the display zone by `triage_core`, never by
/// DuckDB.
pub(crate) const DUCKDB_TIME_ZONE: &str = "UTC";

/// Open the database with `INSTANCE_SETTINGS` and `RESOURCE_BOUNDS`, in
/// `DUCKDB_TIME_ZONE`, turning DuckDB's "someone else holds this file" into `CaseLocked`.
/// DuckDB shares a file between processes that open it read-only and gives
/// it whole to one that opens it read-write.
fn connect(path: &Path, mode: AccessMode) -> Result<Connection> {
    let writable = mode == AccessMode::ReadWrite;
    let mut config = Config::default().access_mode(mode)?;
    for (key, value) in INSTANCE_SETTINGS {
        config = config.with(key, value)?;
    }
    let conn = Connection::open_with_flags(path, config).map_err(|e| {
        if is_lock_conflict(&e) {
            EngineError::CaseLocked(path.to_path_buf())
        } else {
            EngineError::from(e)
        }
    })?;
    bound_resources(&conn)?;
    // GLOBAL, so that a clone of the connection (`Case::try_clone`) has it.
    conn.execute_batch(&format!("SET GLOBAL TimeZone = '{DUCKDB_TIME_ZONE}'"))?;
    if writable {
        set_temp_directory(&conn, path)?;
    }
    Ok(conn)
}

/// Set each of `RESOURCE_BOUNDS` on `conn`'s instance to `bounded` of the
/// value DuckDB computed for it, read on the engine's own connection before
/// anything else runs.
fn bound_resources(conn: &Connection) -> Result<()> {
    for (name, cap) in RESOURCE_BOUNDS {
        let default: String = conn.query_row(
            "SELECT value FROM duckdb_settings() WHERE name = ?",
            params![name],
            |r| r.get(0),
        )?;
        let bytes = bounded(&default, cap);
        conn.execute_batch(&format!("SET {name} = '{bytes} bytes'"))?;
    }
    Ok(())
}

/// Point DuckDB's temporary directory at `<data folder>/tmp`, so spills stay
/// beside the case. DuckDB makes the directory when it first spills, so it
/// need not exist; a read-only open leaves DuckDB's default, which it never
/// writes through.
fn set_temp_directory(conn: &Connection, path: &Path) -> Result<()> {
    let tmp = data_dir_of(path).join("tmp");
    conn.execute_batch(&format!(
        "SET temp_directory = {}",
        quote_literal(&tmp.to_string_lossy())
    ))?;
    Ok(())
}

/// The smaller of `cap` and `default`, a size as DuckDB writes one
/// (`"12.3 GiB"`, `"512 bytes"`). DuckDB rounds it to one decimal, so it is
/// read as the smallest size that rounds to it, which is never above the
/// true value. A default that states no size (`max_temp_directory_size`
/// before the first spill says "90% of available disk space") gives `cap`:
/// on a volume with less than `cap / 0.9` free, that is looser than
/// DuckDB's rule would be once computed, which only the free space of the
/// volume could tell, and the engine does not read it.
fn bounded(default: &str, cap: u64) -> u64 {
    size_at_least(default).map_or(cap, |d| d.min(cap))
}

/// The smallest byte count DuckDB would write as `text`, if it is a size.
fn size_at_least(text: &str) -> Option<u64> {
    let (number, unit) = text.trim().split_once(' ')?;
    let scale: u64 = match unit {
        "bytes" | "byte" => 1,
        "KiB" => 1 << 10,
        "MiB" => 1 << 20,
        "GiB" => 1 << 30,
        "TiB" => 1 << 40,
        "PiB" => 1 << 50,
        _ => return None,
    };
    let value: f64 = number
        .parse()
        .ok()
        .filter(|v: &f64| v.is_finite() && *v >= 0.0)?;
    // One decimal shown: the true value is at least 0.05 of a unit below.
    let rounded_from = if scale == 1 {
        value
    } else {
        (value - 0.05).max(0.0)
    };
    // Saturates for a size too large for u64, and is whole bytes.
    Some((rounded_from * scale as f64) as u64)
}

/// DuckDB reports a lock conflict only as message text, and the text is the
/// operating system's: POSIX `fcntl` locking says "Could not set lock ...
/// Conflicting lock is held", Windows' sharing violation says the file "is
/// being used by another process".
pub(crate) fn is_lock_conflict(e: &duckdb::Error) -> bool {
    let message = e.to_string();
    [
        "Could not set lock",
        "Conflicting lock",
        "being used by another process",
        "already open",
    ]
    .iter()
    .any(|needle| message.contains(needle))
}

/// The `ox.meta` format of the case at `path`, refused when this build
/// does not read it. `conn`'s default database must be the case.
pub(crate) fn check_format(conn: &Connection, path: &Path) -> Result<u32> {
    let format = read_format(conn, path)?;
    if format > CASE_FORMAT {
        return Err(EngineError::NeedsUpgrade {
            found: format,
            expected: CASE_FORMAT,
        });
    }
    if format < OLDEST_FORMAT {
        return Err(EngineError::Invalid(format!(
            "{} declares case format {format}, which never existed",
            path.display()
        )));
    }
    Ok(format)
}

fn read_format(conn: &Connection, path: &Path) -> Result<u32> {
    let not_a_case = || {
        EngineError::Invalid(format!(
            "{} is a DuckDB database but not an OxideLens case (no format in ox.meta)",
            path.display()
        ))
    };
    let has_meta: i64 = conn.query_row(
        "SELECT count(*) FROM duckdb_tables() \
         WHERE database_name = current_database() \
           AND schema_name = 'ox' AND table_name = 'meta'",
        [],
        |r| r.get(0),
    )?;
    if has_meta == 0 {
        return Err(not_a_case());
    }
    let text: String = conn
        .query_row("SELECT value FROM ox.meta WHERE key = 'format'", [], |r| {
            r.get(0)
        })
        .map_err(|e| match e {
            duckdb::Error::QueryReturnedNoRows => not_a_case(),
            other => other.into(),
        })?;
    parse_format(&text, path)
}

fn parse_format(text: &str, path: &Path) -> Result<u32> {
    text.parse().map_err(|_| {
        EngineError::Invalid(format!(
            "{} declares a case format that is not a number: {text:?}",
            path.display()
        ))
    })
}

/// DuckDB's write-ahead log sits beside the database as `<file>.wal`.
/// Whether anything is at `path`: a file, a directory, or a link, even one
/// pointing nowhere (which `Path::try_exists` reports as absent).
fn entry_exists(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Refuse when `path` has a write-ahead log beside it: DuckDB would replay a
/// log it finds there into whatever file comes to be at `path`.
fn refuse_wal(path: &Path) -> Result<()> {
    let wal = wal_path(path);
    if entry_exists(&wal)? {
        return Err(EngineError::Invalid(format!(
            "{} already exists; a case is never written beside another's log",
            wal.display()
        )));
    }
    Ok(())
}

/// The longest path, in UTF-16 units, DuckDB 1.5 opens on Windows: it does
/// not take the verbatim `\\?\` form for a database file.
#[cfg(windows)]
const DUCKDB_PATH_MAX: usize = 259;

/// Refuse a path DuckDB could not open, before anything is written.
fn refuse_too_long_for_duckdb(path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let absolute = std::path::absolute(path)?;
        if absolute.as_os_str().encode_wide().count() > DUCKDB_PATH_MAX {
            return Err(EngineError::Invalid(format!(
                "{} is too long for DuckDB to write a database at (at most {DUCKDB_PATH_MAX} \
                 characters for the working copy beside it); choose a shorter path",
                path.display()
            )));
        }
    }
    #[cfg(not(windows))]
    let _ = path;
    Ok(())
}

/// Remove compaction's working directory: the copy and its log by name,
/// then the directory, which fails if anything else was put in it, rather
/// than delete what this call did not write.
fn remove_staging(staging: &Path, copy: &Path) -> std::io::Result<()> {
    for file in [copy.to_path_buf(), wal_path(copy)] {
        match std::fs::remove_file(&file) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    std::fs::remove_dir(staging)
}

/// Give the finished file `from` the name `to`, which must not exist: a
/// hard link fails when `to` exists, where a rename would replace it on
/// some systems. `from` is left for its caller to remove.
fn publish_new(from: &Path, to: &Path) -> Result<()> {
    refuse_wal(to)?;
    std::fs::hard_link(from, to).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => EngineError::Invalid(format!(
            "{} already exists; a new case never overwrites a file",
            to.display()
        )),
        _ => EngineError::from(e),
    })
}

pub(crate) fn wal_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".wal");
    PathBuf::from(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `X.duckdb` has `X.data`; a path without the suffix gets `.data`
    /// appended to its whole file name.
    #[test]
    fn data_dir_replaces_the_suffix_or_appends() {
        assert_eq!(
            data_dir_of(Path::new("a/b/IR-1.case.duckdb")),
            Path::new("a/b/IR-1.case.data")
        );
        assert_eq!(
            data_dir_of(Path::new("a/b/IR-1.case")),
            Path::new("a/b/IR-1.case.data")
        );
        assert_eq!(
            data_dir_of(Path::new("case.duckdb.bak")),
            Path::new("case.duckdb.bak.data")
        );
    }

    /// The bound in force is the smaller of the cap and DuckDB's default,
    /// read as no more than DuckDB's rounded text could mean: a machine
    /// smaller than the cap keeps DuckDB's default.
    #[test]
    fn a_bound_is_the_smaller_of_the_cap_and_the_default() {
        let gib = 1u64 << 30;
        // A machine whose default is below the cap keeps (just under) it.
        let small = bounded("3.2 GiB", 8 * gib);
        assert!(small <= 3 * gib + gib / 5 && small > 3 * gib, "{small}");
        // One whose default is above it gets the cap.
        assert_eq!(bounded("100.0 GiB", 8 * gib), 8 * gib);
        assert_eq!(bounded("1.0 TiB", 100 * gib), 100 * gib);
        assert_eq!(bounded("512 bytes", 8 * gib), 512);
        assert_eq!(
            bounded("117.7 MiB", 8 * gib),
            (117.65 * (1u64 << 20) as f64) as u64
        );
        // A default that states no size gives the cap.
        assert_eq!(bounded("90% of available disk space", 100 * gib), 100 * gib);
        assert_eq!(bounded("", 7), 7);
        assert_eq!(bounded("NaN GiB", 7), 7);
        assert_eq!(bounded("-1.0 GiB", 7), 7);
        assert_eq!(bounded("1e300 PiB", 7), 7);
    }

    /// Reviewed: a file that appears at the name while the copy is made is
    /// neither replaced nor removed.
    #[test]
    fn publishing_never_replaces_a_file_that_appeared_meanwhile() {
        let d = oxl_fixtures::tempdir().unwrap();
        let (from, to) = (d.path().join("copy.duckdb"), d.path().join("out.duckdb"));
        std::fs::write(&from, b"the copy").unwrap();
        std::fs::write(&to, b"someone else's").unwrap();
        assert_eq!(publish_new(&from, &to).unwrap_err().code(), "invalid");
        assert_eq!(std::fs::read(&to).unwrap(), b"someone else's");
        assert_eq!(std::fs::read(&from).unwrap(), b"the copy");
        std::fs::remove_file(&to).unwrap();
        publish_new(&from, &to).unwrap();
        assert_eq!(std::fs::read(&to).unwrap(), b"the copy");
    }

    /// Reviewed: cleanup removes the copy and its log, and leaves anything
    /// else that was put in the working directory, saying it could not.
    #[test]
    fn cleanup_removes_only_what_compaction_wrote() {
        let d = oxl_fixtures::tempdir().unwrap();
        let staging = d.path().join(".oxc-test");
        std::fs::create_dir(&staging).unwrap();
        let copy = staging.join("c.duckdb");
        std::fs::write(&copy, b"copy").unwrap();
        std::fs::write(wal_path(&copy), b"log").unwrap();
        std::fs::write(staging.join("theirs"), b"not ours").unwrap();
        assert!(remove_staging(&staging, &copy).is_err());
        assert_eq!(std::fs::read(staging.join("theirs")).unwrap(), b"not ours");
        assert!(!copy.exists() && !wal_path(&copy).exists());
        std::fs::remove_file(staging.join("theirs")).unwrap();
        std::fs::write(&copy, b"copy").unwrap();
        remove_staging(&staging, &copy).unwrap();
        assert!(!staging.exists());
    }

    /// Reviewed: a link at the log's name counts as a log, even one that
    /// points nowhere. Skipped where links cannot be made (Windows without
    /// the right).
    #[test]
    fn a_dangling_link_counts_as_an_existing_log() {
        let d = oxl_fixtures::tempdir().unwrap();
        let out = d.path().join("out.duckdb");
        let missing = d.path().join("nowhere");
        #[cfg(windows)]
        let linked = std::os::windows::fs::symlink_file(&missing, wal_path(&out));
        #[cfg(unix)]
        let linked = std::os::unix::fs::symlink(&missing, wal_path(&out));
        if linked.is_err() {
            return;
        }
        assert!(!wal_path(&out).try_exists().unwrap());
        assert_eq!(refuse_wal(&out).unwrap_err().code(), "invalid");
    }

    /// Reviewed: the working copy's path is what DuckDB opens, so one too
    /// long for it is refused before anything is written.
    #[cfg(windows)]
    #[test]
    fn a_path_too_long_for_duckdb_is_refused_before_anything_is_written() {
        let d = oxl_fixtures::tempdir().unwrap();
        let mut parent = d.path().to_path_buf();
        while parent.as_os_str().len() < 250 {
            parent.push("deep-directory-name");
        }
        std::fs::create_dir_all(&parent).unwrap();
        let case = Case::create(
            &d.path().join("a.case.duckdb"),
            "IR-1",
            &Actor::Analyst("tester".into()),
        )
        .unwrap();
        let out = parent.join("x.duckdb");
        assert_eq!(case.compact_to(&out).unwrap_err().code(), "invalid");
        assert_eq!(std::fs::read_dir(&parent).unwrap().count(), 0);
        // A short directory with a long name: the working copy would fit,
        // the published file would not.
        let long_name = format!("{}.duckdb", "n".repeat(255 - d.path().as_os_str().len()));
        let out = d.path().join(long_name);
        assert_eq!(case.compact_to(&out).unwrap_err().code(), "invalid");
        assert!(!out.exists());
    }

    /// Reviewed: DuckDB takes the path as text, and a lossy one could name
    /// another file, so a path that is not Unicode is refused before
    /// anything is written.
    #[test]
    fn a_path_that_is_not_unicode_is_refused_before_anything_is_written() {
        let d = oxl_fixtures::tempdir().unwrap();
        #[cfg(windows)]
        let mut name = {
            use std::os::windows::ffi::OsStringExt;
            std::ffi::OsString::from_wide(&[0xD800])
        };
        #[cfg(unix)]
        let mut name = {
            use std::os::unix::ffi::OsStrExt;
            std::ffi::OsStr::from_bytes(b"\xff").to_os_string()
        };
        name.push(".duckdb");
        let out = d.path().join(name);
        assert!(out.to_str().is_none());
        let case = Case::create(
            &d.path().join("a.case.duckdb"),
            "IR-1",
            &Actor::Analyst("tester".into()),
        )
        .unwrap();
        assert_eq!(case.compact_to(&out).unwrap_err().code(), "invalid");
        let written: Vec<String> = std::fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| !n.starts_with("a.case.duckdb"))
            .collect();
        assert!(written.is_empty(), "{written:?}");
    }
}
