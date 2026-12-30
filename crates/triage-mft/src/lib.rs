//! NTFS $MFT / $J (UsnJrnl) / $Boot / $SDS / $I30 / $LogFile parser, vendored
//! from the standalone MFTriage project. Records derive `Serialize` (PascalCase)
//! ready for the TriageSuite OutputRouter. CLI/discovery/output live in the `mft-triage` binary crate.

pub mod boot;
pub mod detail;
pub mod detect;
pub mod dotnet;
pub mod dump;
pub mod error;
pub mod i30;
pub mod logfile;
pub mod mft;
pub mod record;
pub mod rewind;
pub mod sds;
pub mod security;
pub mod usn;
