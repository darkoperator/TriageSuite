//! TriageSuite patch (see `PATCHES.md`): what reading a chunk may cost.
//!
//! A chunk's records can show the same bytes any number of times, through
//! templates, substitutions, offsets and names, so the size of the input
//! bounds nothing by itself. Instead, everything done for a record is charged
//! here where it is done, and a charge that does not fit is an error.

use crate::err::{EvtxError, Result};

/// The charge for one element, attribute or node, built, cloned or shown. In
/// the unit of [`Budget`]: about what handling one byte of text costs.
pub const NODE_COST: usize = 32;

/// The charge for one record, whatever it holds.
pub const RECORD_COST: usize = 2048;

/// The most one chunk may cost. Its arena is only freed with the chunk, so
/// this bounds memory. See `PATCHES.md` for the largest real chunk.
pub const MAX_CHUNK_COST: usize = 80 << 20;

/// What is left to spend.
#[derive(Debug)]
pub struct Budget {
    limit: usize,
    left: usize,
    refused: bool,
}

impl Budget {
    pub fn new(limit: usize) -> Self {
        Budget {
            limit,
            left: limit,
            refused: false,
        }
    }

    /// Spend `cost`, or fail and spend nothing if that much is not left.
    pub fn charge(&mut self, cost: usize) -> Result<()> {
        match self.left.checked_sub(cost) {
            Some(left) => {
                self.left = left;
                Ok(())
            }
            None => {
                self.refused = true;
                Err(EvtxError::FailedToCreateRecordModel(
                    "chunk costs too much to read",
                ))
            }
        }
    }

    pub fn spent(&self) -> usize {
        self.limit - self.left
    }

    /// Whether a charge was ever refused.
    pub fn refused(&self) -> bool {
        self.refused
    }
}
