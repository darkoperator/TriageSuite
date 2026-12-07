//! The activity log (ruling S10): every request the bridge answered this
//! window session, newest last, the last `MAX_ACTIVITY` kept in memory.
//! Nothing goes in the case, and a command run directly with the app closed
//! is never seen. Each row is announced as it is logged (`agent-activity`).
//!
//! A row's `command` is the CLI's command path and `args` its arguments as
//! the CLI sent them: evidence text can be in them, so the window draws
//! them as untrusted text (`displaySafe`).
//!
//! The log also answers what the agent chip shows (ruling S11): which agent
//! is working (a request of its running, or one answered within
//! `WORKING_FOR`), and the last agent seen this session.

use crate::state::AppState;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// The rows the log keeps; the oldest goes first.
pub const MAX_ACTIVITY: usize = 500;
/// How long after its last request an agent still counts as working.
pub const WORKING_FOR: Duration = Duration::from_secs(10);

/// One request the bridge answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
pub struct ActivityRow {
    /// When it was answered, UTC (`YYYY-MM-DDTHH:MM:SS.ffffffZ`).
    pub at: String,
    /// `at` on the open case's display zone's clock, to the second: the
    /// zone when it was announced, and the zone now when it is listed.
    pub at_shown: String,
    /// Who the request ran as (`agent:claude`, `analyst:tester`); `unknown`
    /// when its `--as` names no actor.
    pub actor: String,
    pub agent: bool,
    /// The CLI's command path (`mark set`); `usage` when the line did not
    /// parse.
    pub command: String,
    /// The arguments as sent, as text. Untrusted.
    pub args: String,
    pub exit: u8,
    /// From the request's arrival to its last byte of answer.
    pub ms: u64,
    /// It changed the case (a write that told the window so).
    pub wrote: bool,
}

#[derive(Default)]
struct Inner {
    rows: VecDeque<ActivityRow>,
    /// The agent whose request is running now.
    running: Option<String>,
    /// The agent of the last request answered, and when.
    last: Option<(String, Instant)>,
}

/// The log of one window session.
#[derive(Default)]
pub struct ActivityLog {
    inner: Mutex<Inner>,
}

impl ActivityLog {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        // Every field is replaced whole; a panic leaves nothing half-done.
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A request of `agent` (its name, without `agent:`) began; `None` for
    /// an analyst's.
    pub(crate) fn begin(&self, agent: Option<&str>) {
        self.lock().running = agent.map(str::to_string);
    }

    /// Log `row`, answered; `agent` is its agent's name, as for `begin`.
    pub(crate) fn record(&self, row: ActivityRow, agent: Option<&str>) {
        let mut inner = self.lock();
        inner.running = None;
        if let Some(name) = agent {
            inner.last = Some((name.to_string(), Instant::now()));
        }
        inner.rows.push_back(row);
        while inner.rows.len() > MAX_ACTIVITY {
            inner.rows.pop_front();
        }
    }

    /// The newest `limit` rows (at most `MAX_ACTIVITY`), newest last.
    pub fn list(&self, limit: usize) -> Vec<ActivityRow> {
        let inner = self.lock();
        let skip = inner.rows.len().saturating_sub(limit.min(MAX_ACTIVITY));
        inner.rows.iter().skip(skip).cloned().collect()
    }

    /// The agent working now: its request is running, or it was answered
    /// less than `WORKING_FOR` ago.
    pub fn agent_working(&self) -> Option<String> {
        let inner = self.lock();
        inner.running.clone().or_else(|| {
            inner
                .last
                .as_ref()
                .filter(|(_, at)| at.elapsed() < WORKING_FOR)
                .map(|(name, _)| name.clone())
        })
    }

    /// The last agent that made a request this session.
    pub fn last_agent(&self) -> Option<String> {
        let inner = self.lock();
        inner
            .running
            .clone()
            .or_else(|| inner.last.as_ref().map(|(name, _)| name.clone()))
    }
}

/// The newest `limit` requests the bridge answered this session (at most
/// `MAX_ACTIVITY`), newest last, each `at_shown` on the clock of the open
/// case's display zone now, whatever zone it was logged under. With no case
/// open the rows keep the times they were logged with.
pub fn activity_list(state: &AppState, limit: u32) -> Vec<ActivityRow> {
    let mut rows = state
        .activity()
        .list(usize::try_from(limit).unwrap_or(MAX_ACTIVITY));
    if let Ok(open) = state.current() {
        let zone = open.zone();
        for row in &mut rows {
            row.at_shown = shown(&row.at, &zone);
        }
    }
    rows
}

/// `at` (UTC, from `now_iso`) on `zone`'s clock, to the second; `at` itself,
/// to the second, for a zone the engine does not know.
pub(crate) fn shown(at: &str, zone: &str) -> String {
    let second = at.get(..19).unwrap_or(at);
    triage_core::timestamp::zone::render_utc_text(&format!("{second}Z"), zone)
        .map_or_else(|| second.replace('T', " "), |r| r.local)
}

pub mod commands {
    use super::ActivityRow;
    use crate::state::AppState;
    use tauri::State;

    #[tauri::command(async)]
    pub fn activity_list(state: State<'_, AppState>, limit: u32) -> Vec<ActivityRow> {
        super::activity_list(&state, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(n: usize) -> ActivityRow {
        ActivityRow {
            at: "2026-12-07T10:00:00.000000Z".into(),
            at_shown: "2026-12-07 10:00:00".into(),
            actor: "agent:claude".into(),
            agent: true,
            command: format!("c{n}"),
            args: String::new(),
            exit: 0,
            ms: 1,
            wrote: false,
        }
    }

    #[test]
    fn the_log_keeps_the_newest_rows_newest_last() {
        let log = ActivityLog::default();
        for n in 0..=MAX_ACTIVITY {
            log.record(row(n), None);
        }
        let all = log.list(usize::MAX);
        assert_eq!(all.len(), MAX_ACTIVITY);
        assert_eq!(all[0].command, "c1");
        assert_eq!(all[MAX_ACTIVITY - 1].command, format!("c{MAX_ACTIVITY}"));
        let two: Vec<String> = log.list(2).into_iter().map(|r| r.command).collect();
        assert_eq!(
            two,
            [format!("c{}", MAX_ACTIVITY - 1), format!("c{MAX_ACTIVITY}")]
        );
        assert!(log.list(0).is_empty());
    }

    #[test]
    fn an_agent_works_while_its_request_runs_and_after() {
        let log = ActivityLog::default();
        assert_eq!((log.agent_working(), log.last_agent()), (None, None));
        log.begin(None);
        assert_eq!(log.agent_working(), None);
        log.record(row(0), None);
        log.begin(Some("claude"));
        assert_eq!(log.agent_working().as_deref(), Some("claude"));
        log.record(row(1), Some("claude"));
        assert_eq!(log.agent_working().as_deref(), Some("claude"));
        assert_eq!(log.last_agent().as_deref(), Some("claude"));
        // An analyst's request since changes neither.
        log.begin(None);
        log.record(row(2), None);
        assert_eq!(log.last_agent().as_deref(), Some("claude"));
        // Past WORKING_FOR, the agent is idle and still the last seen.
        log.lock().last = Some((
            "claude".into(),
            Instant::now()
                .checked_sub(WORKING_FOR + Duration::from_secs(1))
                .unwrap(),
        ));
        assert_eq!(log.agent_working(), None);
        assert_eq!(log.last_agent().as_deref(), Some("claude"));
    }
}
