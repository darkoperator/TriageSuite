//! Windows `.evtx` event-log parser + Zimmerman maps engine, vendored from the
//! standalone EVTXTriage project. `EventRecord` derives `Serialize` (EvtxECmd
//! column names) ready for the TriageSuite OutputRouter. CLI/discovery/output
//! and the maps corpus live in the `evtx-triage` binary crate.

pub mod error;
pub mod maps;
pub mod parser;
pub mod record;
mod refine;
mod render;

pub use error::{EvtxTriageError, Result};
pub use maps::MapIndex;
pub use parser::{
    parse_evtx_file, visit_evtx_file, visit_evtx_file_reported, visit_evtx_file_sharing, Allowance,
    ParseOptions, ReadReport, VisitError, WithoutId,
};
pub use record::EventRecord;
pub use refine::MapWork;

/// Prints a warning as one line. Names of files and what errors quote can come
/// out of the evidence.
fn warn(message: &str) {
    eprintln!("warning: {}", triage_core::text::printable(message));
}
