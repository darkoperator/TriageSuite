//! The external tools the suite runs but does not ship: Hayabusa and Takajo.

pub mod platform;

pub use platform::{asset_suffix, pick_asset, Arch, Os, Platform, Tool};
