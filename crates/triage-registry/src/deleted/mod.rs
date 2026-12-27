//! Deleted-record recovery as Registry 2026.10.1 does it (RECmd's default
//! `--recover true`), over the hive image rather than through notatin.
//!
//! [`catalogue`] is the first step: every key node and value record Registry
//! keeps while walking the hbins with `recoverDeleted` on, the allocated
//! ones in place and the free ones carved out of cell slack.

mod catalogue;
mod record;
mod recovery;

pub use catalogue::{carve, catalogue, Catalogue, Record};
pub use record::{vk_data_block, DataBlock, NkRecord, VkRecord};
pub use recovery::{
    live_key_offset, RecoveredContent, RecoveredKey, RecoveredValue, Recovery, MAX_RECOVERED_DEPTH,
};
