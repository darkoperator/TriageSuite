//! Making, opening and closing the case the window works on, and what the
//! window reads about the case as a whole: its summary, a relation's
//! columns, the run sessions, the hosts' own zones, and the display zone.
//! One case is open at a time; opening another closes the first. Opening a
//! step 1 (format 1) case upgrades it in place (`Case::open`). Opening or
//! making a case puts it first in the recent list.

use super::At;
use crate::error::CmdError;
use crate::state::AppState;
use oxl_engine::{
    Case, ColumnMeta, HostZone, MarkCounts, RelationInfo, Session, SourceInfo, SqlType,
    TimeSemantics,
};
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::Path;

/// What `display_zone_set` changes.
const DISPLAY_ZONE: &[&str] = &["display_zone"];
/// What `column_declare` and `primary_time_set` change: the catalog, which
/// moves the typed columns, the times every view reads, and the counts of
/// values that failed to convert.
const CATALOG: &[&str] = &["catalog"];

/// What the window shows about the open case.
#[derive(Debug, Clone, Serialize, ts_rs::TS)]
pub struct CaseSummary {
    pub path: String,
    /// The name the case was made with.
    pub name: String,
    pub case_id: String,
    pub format: u32,
    pub display_zone: String,
    /// Every host with rows in a relation, sorted.
    pub hosts: Vec<String>,
    pub relations: Vec<RelationInfo>,
    pub sources: Vec<SourceInfo>,
    pub mark_counts: MarkCounts,
}

/// The summary of `case`, read on that connection.
pub fn summary(case: &Case) -> oxl_engine::Result<CaseSummary> {
    let info = case.info()?;
    let relations = oxl_engine::relations(case)?;
    let hosts: BTreeSet<String> = relations.iter().flat_map(|r| r.hosts.clone()).collect();
    Ok(CaseSummary {
        path: case.path().display().to_string(),
        name: info.name,
        case_id: case.case_id()?,
        format: case.format(),
        display_zone: oxl_engine::display_zone(case)?,
        hosts: hosts.into_iter().collect(),
        relations,
        sources: oxl_engine::sources(case)?,
        mark_counts: oxl_engine::mark_counts(case)?,
    })
}

/// Make a new case at `path` (a `.duckdb` name that does not exist yet)
/// called `name`, and open it.
pub fn case_new(state: &AppState, path: &Path, name: &str) -> Result<CaseSummary, CmdError> {
    let actor = state.actor();
    let summary = state.open_with(|| Case::create(path, name, &actor), summary)?;
    remember(state, &summary.path);
    Ok(summary)
}

/// Open the case at `path`, closing the one open now. An older case is
/// upgraded under the app's analyst.
pub fn case_open(state: &AppState, path: &Path) -> Result<CaseSummary, CmdError> {
    let actor = state.actor();
    let summary = state.open_with(|| Case::open_by(path, &actor), summary)?;
    remember(state, &summary.path);
    Ok(summary)
}

/// Close the open case, if there is one. Queries running on it answer
/// `interrupted`.
pub fn case_close(state: &AppState) -> Result<(), CmdError> {
    state.close()
}

/// Put `path` first in the recent list. The case is open either way: a
/// settings file that cannot be written is not worth failing the open over,
/// and the next save tries again.
fn remember(state: &AppState, path: &str) {
    let _ = state.settings.update(|s| s.add_recent(path));
}

/// The open case's summary, read as a query.
pub fn case_summary(state: &AppState, at: At<'_>) -> Result<CaseSummary, CmdError> {
    at.read(state, summary)
}

/// Every catalogued column of `relation`, in display order.
pub fn columns(state: &AppState, at: At<'_>, relation: &str) -> Result<Vec<ColumnMeta>, CmdError> {
    at.read(state, |c| {
        Ok(oxl_engine::columns(c, relation)?
            .iter()
            .map(ColumnMeta::from)
            .collect())
    })
}

/// The run sessions the case offers.
pub fn sessions(state: &AppState, at: At<'_>) -> Result<Vec<Session>, CmdError> {
    at.read(state, oxl_engine::sessions)
}

/// Each host's own time zone, as its registry recorded it.
pub fn host_zones(state: &AppState, at: At<'_>) -> Result<Vec<HostZone>, CmdError> {
    at.read(state, oxl_engine::host_zones)
}

/// Every display zone this build knows, `UTC` first, then the IANA names
/// sorted. A list compiled into the app: no case and no query.
pub fn zone_names() -> Vec<String> {
    triage_core::timestamp::zone::names()
        .iter()
        .map(|n| n.to_string())
        .collect()
}

/// The IOC type the I key preselects for `value`: the engine's
/// `guess_ioc_type` (the first type it validates as), or `None`. A rule of
/// the engine's, asked with no case and no query; the analyst confirms.
pub fn ioc_guess(value: &str) -> Option<oxl_engine::IocType> {
    oxl_engine::guess_ioc_type(value)
}

/// The fourteen ATT&CK Enterprise tactics an entry may name, in the
/// engine's order: the Timeline's tactic filter and the entry editor offer
/// these. A list compiled into the engine: no case and no query.
pub fn tactics() -> Vec<String> {
    oxl_engine::TACTICS.map(String::from).to_vec()
}

/// Set the case's display zone; `case-changed` with `display_zone`.
pub fn display_zone_set(state: &AppState, zone: &str) -> Result<(), CmdError> {
    let actor = state.actor();
    state.write(DISPLAY_ZONE, |c| {
        oxl_engine::set_display_zone(c, zone, &actor)
    })
}

/// Declare `relation.column`'s type and, for a timestamp, its zone (the
/// engine's `declare_type`, which refuses what it does not accept);
/// `case-changed` with `catalog`.
pub fn column_declare(
    state: &AppState,
    relation: &str,
    column: &str,
    sql_type: SqlType,
    semantics: Option<TimeSemantics>,
) -> Result<(), CmdError> {
    let actor = state.actor();
    state.write(CATALOG, |c| {
        oxl_engine::declare_type(c, relation, column, sql_type, semantics, &actor)
    })
}

/// Make `column` (a typed timestamp) `relation`'s primary time, or clear it
/// with `None` (the engine's `set_primary_time`). Given `sql_type` (and its
/// `semantics`), the column is declared first, in the same transaction
/// (`declare_primary_time`, ruling R-12c): a refusal of either part writes
/// nothing. One `case-changed` with `catalog`.
pub fn primary_time_set(
    state: &AppState,
    relation: &str,
    column: Option<&str>,
    sql_type: Option<SqlType>,
    semantics: Option<TimeSemantics>,
) -> Result<(), CmdError> {
    let actor = state.actor();
    match (column, sql_type) {
        (_, None) if semantics.is_some() => Err(CmdError::invalid(
            "a zone is declared with a type: give the column's type too",
        )),
        (None, Some(_)) => Err(CmdError::invalid(
            "a type is declared for a column: name the column to make the primary time",
        )),
        (Some(column), Some(sql_type)) => state.write(CATALOG, |c| {
            oxl_engine::declare_primary_time(c, relation, column, sql_type, semantics, &actor)
        }),
        (column, None) => state.write(CATALOG, |c| {
            oxl_engine::set_primary_time(c, relation, column, &actor)
        }),
    }
}

pub mod commands {
    use super::CaseSummary;
    use crate::cmd::At;
    use crate::error::CmdError;
    use crate::state::AppState;
    use oxl_engine::{ColumnMeta, HostZone, Session};
    use std::path::PathBuf;
    use tauri::State;

    #[tauri::command(async)]
    pub fn case_summary(
        state: State<'_, AppState>,
        query_id: String,
        slot: String,
    ) -> Result<CaseSummary, CmdError> {
        super::case_summary(&state, At::new(&query_id, &slot))
    }

    #[tauri::command(async)]
    pub fn columns(
        state: State<'_, AppState>,
        query_id: String,
        slot: String,
        relation: String,
    ) -> Result<Vec<ColumnMeta>, CmdError> {
        super::columns(&state, At::new(&query_id, &slot), &relation)
    }

    #[tauri::command(async)]
    pub fn sessions(
        state: State<'_, AppState>,
        query_id: String,
        slot: String,
    ) -> Result<Vec<Session>, CmdError> {
        super::sessions(&state, At::new(&query_id, &slot))
    }

    #[tauri::command(async)]
    pub fn host_zones(
        state: State<'_, AppState>,
        query_id: String,
        slot: String,
    ) -> Result<Vec<HostZone>, CmdError> {
        super::host_zones(&state, At::new(&query_id, &slot))
    }

    #[tauri::command(async)]
    pub fn zone_names() -> Vec<String> {
        super::zone_names()
    }

    #[tauri::command(async)]
    pub fn ioc_guess(value: String) -> Option<oxl_engine::IocType> {
        super::ioc_guess(&value)
    }

    #[tauri::command(async)]
    pub fn tactics() -> Vec<String> {
        super::tactics()
    }

    #[tauri::command(async)]
    pub fn display_zone_set(state: State<'_, AppState>, zone: String) -> Result<(), CmdError> {
        super::display_zone_set(&state, &zone)
    }

    #[tauri::command(async)]
    pub fn column_declare(
        state: State<'_, AppState>,
        relation: String,
        column: String,
        sql_type: oxl_engine::SqlType,
        semantics: Option<oxl_engine::TimeSemantics>,
    ) -> Result<(), CmdError> {
        super::column_declare(&state, &relation, &column, sql_type, semantics)
    }

    #[tauri::command(async)]
    pub fn primary_time_set(
        state: State<'_, AppState>,
        relation: String,
        column: Option<String>,
        sql_type: Option<oxl_engine::SqlType>,
        semantics: Option<oxl_engine::TimeSemantics>,
    ) -> Result<(), CmdError> {
        super::primary_time_set(&state, &relation, column.as_deref(), sql_type, semantics)
    }

    #[tauri::command(async)]
    pub fn case_new(
        state: State<'_, AppState>,
        path: PathBuf,
        name: String,
    ) -> Result<CaseSummary, CmdError> {
        super::case_new(&state, &path, &name)
    }

    #[tauri::command(async)]
    pub fn case_open(state: State<'_, AppState>, path: PathBuf) -> Result<CaseSummary, CmdError> {
        super::case_open(&state, &path)
    }

    #[tauri::command(async)]
    pub fn case_close(state: State<'_, AppState>) -> Result<(), CmdError> {
        super::case_close(&state)
    }
}
