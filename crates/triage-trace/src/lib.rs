//! `TriageSuite trace`: selected Windows event records, typed, and the boots
//! that bound the reuse of logon and process IDs. Input and output belong to
//! the orchestrator's `trace` subcommand.

pub mod action;
pub mod boot;
pub mod directory;
pub mod edge;
pub mod event;
pub mod host;
pub mod page;
pub mod report;
pub mod routine;
pub mod session;
mod starts;
#[cfg(test)]
pub(crate) mod testing;

pub use action::{actions, is_tool, link_actions, Action, ActionKind, Linked};
pub use boot::{Boot, BootMap, SameBoot};
pub use directory::Directory;
pub use edge::{outbound, Edge, EdgeState, Maker, Outbound, Target};
pub use event::{is_wanted, wanted_ids, Fields, LogonId, RawEvent, SourcePath};
pub use host::{read_hosts, Address, CaptureRoot, Coverage, Host, PrefetchRun};
pub use page::{render, PageOptions};
pub use report::{
    alike, fold, trace, write, write_json, Alike, Fold, Gap, Group, Listed, NextHost, Options,
    Trace, TraceError, CSV_FILES,
};
pub use session::{sessions, KeyBy, Link, Method, Partial, Session, SessionKey, SourceRef};
