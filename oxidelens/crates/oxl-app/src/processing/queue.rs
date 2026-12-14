//! The processing queue's states and the moves between them, as a pure
//! state machine: `step` says where an item goes on an event, or `None` for
//! a move that is not allowed. The manager (`manager`) owns the items and
//! does the work; nothing here runs anything.
//!
//! An item is `validating` while `validate --json` looks at its capture,
//! then `invalid` (no capture it can run) or `queued`. The queue takes one
//! item at a time (ruling P9): `preflight` (capabilities, config check, the
//! time range, the item folder), which either `blocked` it (ruling P10) or
//! starts its run (`running`). Exit 0 and exit 5 are `importing` into the
//! case, then `done` or `partial`; any other exit is `failed`, and a cancel
//! is `cancelled`. `blocked`, `failed`, `partial` and `cancelled` may be
//! retried, which queues the item again for a run into a fresh folder.

use super::events::RunProgress;
use serde::{Deserialize, Serialize};

/// The suite's exit code for a run in which every artifact parsed.
pub const EXIT_OK: i32 = 0;
/// The suite's exit code for a run in which some artifacts failed.
pub const EXIT_PARTIAL: i32 = 5;
/// The suite's exit code for a run stopped on request (`RunExit::Cancelled`).
pub const EXIT_CANCELLED: i32 = 7;

/// Where one item of the queue is, tagged with its `kind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ts_rs::TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ItemState {
    /// `validate --json` is looking at the capture.
    Validating,
    /// The capture holds nothing `run` would process, or could not be
    /// checked: why.
    Invalid {
        reason: String,
    },
    /// Waiting for the queue.
    Queued,
    /// The suite, the config, the time range and the item folder are being
    /// checked.
    Preflight,
    /// Preflight found these reasons not to run; it may be retried.
    Blocked {
        findings: Vec<String>,
    },
    Running,
    /// The run ended with exit 0 or 5 and its output is being added to the
    /// case.
    Importing,
    /// The run exited 0 and its output is in the case. `failed` names the
    /// external tools (`hayabusa`, `takajo`) that failed anyway: they never
    /// change the suite's exit code, so the run is still Done (ruling P17),
    /// but it is not silent about them.
    Done {
        failed: Vec<String>,
    },
    /// The run exited 5 and its output is in the case; these tools (their
    /// `--only` keys) failed.
    Partial {
        failed: Vec<String>,
    },
    /// The run could not start, exited otherwise than 0 or 5, or its output
    /// could not be added. `exit_code` is the run's, when it exited.
    Failed {
        exit_code: Option<i32>,
        message: String,
    },
    /// The analyst cancelled it; nothing was added to the case.
    Cancelled,
}

/// What happens to an item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ItemEvent {
    /// `validate` found a capture `run` will process.
    Validated,
    /// `validate` found none, or could not report.
    Rejected { reason: String },
    /// The queue took the item up.
    Start,
    /// Preflight found reasons not to run.
    Block { findings: Vec<String> },
    /// The run started.
    Spawned,
    /// The run ended: its exit code (`None` when it was killed) and whether
    /// it was cancelled.
    Exited {
        exit_code: Option<i32>,
        cancelled: bool,
    },
    /// The run's output is in the case. `partial` when it exited 5; with
    /// the tools that failed either way.
    Loaded { partial: bool, failed: Vec<String> },
    /// The run could not be started, or its output could not be added.
    Fail {
        exit_code: Option<i32>,
        message: String,
    },
    /// The analyst cancelled it before its run started.
    Cancel,
    /// The analyst asked for it again.
    Retry,
}

/// Where an item in `state` goes on `event`; `None` for a move that is not
/// allowed.
pub fn step(state: &ItemState, event: ItemEvent) -> Option<ItemState> {
    use ItemEvent as E;
    use ItemState as S;
    let next = match (state, event) {
        (S::Validating, E::Validated) => S::Queued,
        (S::Validating, E::Rejected { reason }) => S::Invalid { reason },
        (S::Queued, E::Start) => S::Preflight,
        (S::Queued | S::Preflight, E::Cancel) => S::Cancelled,
        (S::Preflight, E::Block { findings }) => S::Blocked { findings },
        (S::Preflight, E::Spawned) => S::Running,
        (S::Preflight | S::Importing, E::Fail { exit_code, message }) => {
            S::Failed { exit_code, message }
        }
        (
            S::Running,
            E::Exited {
                exit_code,
                cancelled,
            },
        ) => match exit_code {
            // Exit 7 is the suite's own cancelled, whoever asked for it
            // (a Ctrl-C or SIGTERM from outside the app included).
            _ if cancelled => S::Cancelled,
            Some(EXIT_CANCELLED) => S::Cancelled,
            Some(EXIT_OK | EXIT_PARTIAL) => S::Importing,
            _ => S::Failed {
                exit_code,
                message: exit_message(exit_code),
            },
        },
        (S::Importing, E::Loaded { partial, failed }) => {
            if partial {
                S::Partial { failed }
            } else {
                S::Done { failed }
            }
        }
        (S::Blocked { .. } | S::Failed { .. } | S::Partial { .. } | S::Cancelled, E::Retry) => {
            S::Queued
        }
        _ => return None,
    };
    Some(next)
}

/// Why a run that exited `exit_code` failed, by the suite's exit codes
/// (`docs/tools/TriageSuite.md`): for any code but 0 and 5, which are
/// imported, and 7, which is `Cancelled`.
pub fn exit_message(exit_code: Option<i32>) -> String {
    match exit_code {
        None => "TriageSuite was stopped before it finished".to_string(),
        Some(code) => {
            let why = match code {
                2 => "a usage error",
                3 => "the capture was not found or not recognised",
                4 => "an output or manifest failure",
                6 => "every artifact failed",
                _ => "an exit code this OxideLens does not know",
            };
            format!("TriageSuite exited {code}: {why}")
        }
    }
}

/// The warning a Done item carries when tools failed in a run that still
/// exited 0 (`failed` from `ItemState::Done`); `None` when none did.
pub fn done_warning(failed: &[String]) -> Option<String> {
    (!failed.is_empty()).then(|| {
        format!(
            "these tools failed: {} (see their rows; the run still exited 0)",
            failed.join(", ")
        )
    })
}

/// How the item's run is set up. Each field is the run flag of the same
/// name; `start` and `end` are times on the case's display-zone clock
/// (`YYYY-MM-DD HH:MM:SS`), converted to UTC when the item is run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ts_rs::TS)]
#[serde(default)]
pub struct ItemOptions {
    /// `--profile`; the settings' profile when the item was added.
    pub profile: Option<String>,
    pub start: Option<String>,
    pub end: Option<String>,
    /// `--only` tool keys.
    pub only: Vec<String>,
    /// `--skip` tool keys.
    pub skip: Vec<String>,
    pub skip_hashes: bool,
    pub jobs: Option<u32>,
    pub heavy_jobs: Option<u32>,
}

/// One item as the Processing tab shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct ItemView {
    pub id: u32,
    /// The capture's path, as it was added.
    pub capture: String,
    /// The capture's file or folder name.
    pub name: String,
    pub state: ItemState,
    /// Things worth knowing: a host already in the case (ruling P12).
    pub notes: Vec<String>,
    /// Things that may go wrong: collections `run` will skip, config
    /// warnings, little free space.
    pub warnings: Vec<String>,
    pub options: ItemOptions,
    /// What the latest run's progress stream said.
    pub progress: RunProgress,
    /// The latest run's item folder (ruling P5), once preflight made it.
    pub item_dir: Option<String>,
}

/// The open case's processing queue.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ts_rs::TS)]
pub struct QueueView {
    /// The folder this case's runs go under; `null` until one is chosen.
    pub output_parent: Option<String>,
    /// The queue is working through its items: an item is in preflight,
    /// running or importing, or about to be. Closing the case or quitting
    /// now asks first (ruling P13).
    pub running: bool,
    /// In the order they were added.
    pub items: Vec<ItemView>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ItemEvent as E;
    use ItemState as S;

    fn blocked() -> S {
        S::Blocked {
            findings: vec!["no output folder".into()],
        }
    }

    fn failed() -> S {
        S::Failed {
            exit_code: Some(6),
            message: exit_message(Some(6)),
        }
    }

    fn done() -> S {
        S::Done { failed: vec![] }
    }

    fn partial() -> S {
        S::Partial {
            failed: vec!["evtx".into()],
        }
    }

    fn states() -> Vec<S> {
        vec![
            S::Validating,
            S::Invalid {
                reason: "empty".into(),
            },
            S::Queued,
            S::Preflight,
            blocked(),
            S::Running,
            S::Importing,
            done(),
            S::Done {
                failed: vec!["takajo".into()],
            },
            partial(),
            failed(),
            S::Cancelled,
        ]
    }

    fn exited(exit_code: Option<i32>, cancelled: bool) -> E {
        E::Exited {
            exit_code,
            cancelled,
        }
    }

    fn fail() -> E {
        E::Fail {
            exit_code: None,
            message: "could not be started".into(),
        }
    }

    fn events() -> Vec<E> {
        vec![
            E::Validated,
            E::Rejected {
                reason: "empty".into(),
            },
            E::Start,
            E::Block {
                findings: vec!["too old".into()],
            },
            E::Spawned,
            exited(Some(0), false),
            exited(Some(5), false),
            exited(Some(6), false),
            exited(None, false),
            exited(Some(7), true),
            exited(Some(7), false),
            exited(Some(0), true),
            E::Loaded {
                partial: false,
                failed: vec![],
            },
            E::Loaded {
                partial: true,
                failed: vec!["evtx".into()],
            },
            fail(),
            E::Cancel,
            E::Retry,
        ]
    }

    /// Every allowed move, and nothing else: each state against each event
    /// answers exactly what this table says, so a move added or lost in
    /// `step` turns it red.
    #[test]
    fn step_table() {
        let allowed: Vec<(S, E, S)> = vec![
            (S::Validating, E::Validated, S::Queued),
            (
                S::Validating,
                E::Rejected {
                    reason: "empty".into(),
                },
                S::Invalid {
                    reason: "empty".into(),
                },
            ),
            (S::Queued, E::Start, S::Preflight),
            (S::Queued, E::Cancel, S::Cancelled),
            (S::Preflight, E::Cancel, S::Cancelled),
            (
                S::Preflight,
                E::Block {
                    findings: vec!["too old".into()],
                },
                S::Blocked {
                    findings: vec!["too old".into()],
                },
            ),
            (S::Preflight, E::Spawned, S::Running),
            (
                S::Preflight,
                fail(),
                S::Failed {
                    exit_code: None,
                    message: "could not be started".into(),
                },
            ),
            (S::Running, exited(Some(0), false), S::Importing),
            (S::Running, exited(Some(5), false), S::Importing),
            (S::Running, exited(Some(6), false), failed()),
            (
                S::Running,
                exited(None, false),
                S::Failed {
                    exit_code: None,
                    message: "TriageSuite was stopped before it finished".into(),
                },
            ),
            (S::Running, exited(Some(7), true), S::Cancelled),
            // Exit 7 the app did not ask for is still the suite's cancel.
            (S::Running, exited(Some(7), false), S::Cancelled),
            // A cancel that lands as the run finishes by itself still
            // loads nothing.
            (S::Running, exited(Some(0), true), S::Cancelled),
            (
                S::Importing,
                E::Loaded {
                    partial: false,
                    failed: vec![],
                },
                done(),
            ),
            (
                S::Importing,
                E::Loaded {
                    partial: false,
                    failed: vec!["takajo".into()],
                },
                S::Done {
                    failed: vec!["takajo".into()],
                },
            ),
            (
                S::Importing,
                E::Loaded {
                    partial: true,
                    failed: vec!["evtx".into()],
                },
                partial(),
            ),
            (
                S::Importing,
                fail(),
                S::Failed {
                    exit_code: None,
                    message: "could not be started".into(),
                },
            ),
            (blocked(), E::Retry, S::Queued),
            (failed(), E::Retry, S::Queued),
            (partial(), E::Retry, S::Queued),
            (S::Cancelled, E::Retry, S::Queued),
        ];
        for (from, event, to) in &allowed {
            assert_eq!(
                step(from, event.clone()).as_ref(),
                Some(to),
                "{from:?} on {event:?}"
            );
        }
        for from in states() {
            for event in events() {
                let listed = allowed.iter().any(|(f, e, _)| *f == from && *e == event);
                assert_eq!(
                    step(&from, event.clone()).is_some(),
                    listed,
                    "{from:?} on {event:?}"
                );
            }
        }
        // Three that are refused, by name.
        assert_eq!(step(&S::Running, E::Start), None, "Running → Queued");
        assert_eq!(step(&S::Running, E::Retry), None, "Running → Queued");
        assert_eq!(step(&done(), E::Spawned), None, "Done → Running");
        assert_eq!(step(&done(), E::Retry), None, "Done → Queued");
        let invalid = S::Invalid {
            reason: "empty".into(),
        };
        assert_eq!(step(&invalid, E::Start), None, "Invalid → Preflight");
        assert_eq!(step(&invalid, E::Retry), None, "Invalid → Queued");
    }

    /// Exit 0 with an external tool failed is still Done (ruling P17), but
    /// the item names the tool instead of hiding it.
    #[test]
    fn exit_0_with_a_failed_external_tool_warns() {
        let loaded = E::Loaded {
            partial: false,
            failed: vec!["hayabusa".into(), "takajo".into()],
        };
        let Some(S::Done { failed }) = step(&S::Importing, loaded) else {
            panic!("exit 0 is Done");
        };
        assert_eq!(failed, ["hayabusa", "takajo"]);
        assert_eq!(
            done_warning(&failed).as_deref(),
            Some("these tools failed: hayabusa, takajo (see their rows; the run still exited 0)")
        );
        assert_eq!(done_warning(&[]), None);
    }

    #[test]
    fn an_exit_names_its_reason() {
        assert_eq!(
            exit_message(Some(3)),
            "TriageSuite exited 3: the capture was not found or not recognised"
        );
        assert_eq!(
            exit_message(Some(99)),
            "TriageSuite exited 99: an exit code this OxideLens does not know"
        );
    }
}
