//! Reusable Windows Registry engine for RETriage: hive open (transaction-log
//! replay as Registry 2026.10 does it, then deleted-record recovery via
//! notatin), hive-type detection,
//! REG_* value rendering matching RECmd, key-tree traversal, and search.

pub mod deleted;
pub mod hive;
pub mod hivetype;
pub mod image;
pub mod replay;
pub mod value;

pub use hive::{amcache_log_files, log_siblings, Hive, HiveError, OpenOptions};
pub use hivetype::HiveType;
pub use image::{hbin_cells, value_data_slack, HbinCells, RawCell};
pub use replay::DirtyRule;
pub use value::{
    apply_binary_convert, bytes_to_hex_dashed, raw_bytes, render, render_value_data,
    value_type_label, value_type_string, BinaryConvert, RenderedValue,
};

pub mod search;
pub use search::{search_subtree, HitType, Matcher, SearchHit, SearchTargets};

pub mod plugin;
pub use plugin::{PluginRow, PluginValue, RegistryPlugin};
