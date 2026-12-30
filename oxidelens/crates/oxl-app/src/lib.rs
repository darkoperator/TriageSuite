//! The OxideLens desktop app's backend: the Tauri commands over the case
//! engine, and the state they share.
//!
//! The commands are thin: every rule is the engine's. What the app adds is
//! how the engine is driven from a window: one writer connection that alone
//! changes the case (`state`), a pool of reader connections so reads never
//! wait for each other or for a write, and a registry (`queries`) under
//! which every read can be superseded by a newer one or cancelled. Every
//! command is a plain function over `AppState`, which is what the tests
//! call; `cmd::*::commands` wraps each for Tauri. `contract` is the
//! TypeScript the window is built against. `bridge` serves the `oxidelens`
//! CLI's commands on the open case to an agent, and `activity` logs what it
//! served.

pub mod activity;
pub mod bridge;
pub mod cmd;
pub mod contract;
pub mod error;
pub mod events;
pub mod processing;
pub mod queries;
pub mod settings;
pub mod state;

pub use error::CmdError;
pub use state::AppState;

/// The handler and the names it answers to, from one list, so the two
/// cannot differ: `[module path] command`, each command named as its
/// wrapper function is (which is the name Tauri routes by).
macro_rules! handlers {
    ($( [$($path:ident)::*] $name:ident ),* $(,)?) => {
        /// Every command the window may call.
        pub fn invoke_handler<R: tauri::Runtime>(
        ) -> impl Fn(tauri::ipc::Invoke<R>) -> bool + Send + Sync + 'static {
            tauri::generate_handler![$( $($path::)* $name ),*]
        }

        /// The names `invoke_handler` answers to, in its order; the same as
        /// `contract::COMMANDS`.
        pub const HANDLERS: &[&str] = &[$( stringify!($name) ),*];
    };
}

handlers![
    [cmd::case::commands] case_new,
    [cmd::case::commands] case_open,
    [cmd::case::commands] case_close,
    [cmd::case::commands] case_summary,
    [cmd::load::commands] load_run,
    [cmd::load::commands] load_file,
    [cmd::load::commands] load_trace,
    [cmd::load::commands] source_removal_preview,
    [cmd::load::commands] source_remove,
    [cmd::case::commands] columns,
    [cmd::case::commands] sessions,
    [cmd::case::commands] host_zones,
    [cmd::case::commands] zone_names,
    [cmd::case::commands] ioc_guess,
    [cmd::case::commands] tactics,
    [cmd::case::commands] display_zone_set,
    [cmd::case::commands] column_declare,
    [cmd::case::commands] primary_time_set,
    [cmd::grid::commands] grid_page,
    [cmd::grid::commands] grid_counts,
    [cmd::grid::commands] grid_groups,
    [cmd::grid::commands] grid_histogram,
    [cmd::grid::commands] grid_values,
    [cmd::grid::commands] grid_empty_columns,
    [cmd::grid::commands] grid_matches,
    [cmd::grid::commands] grid_match_count,
    [cmd::grid::commands] grid_row_offset,
    [cmd::grid::commands] grid_row_ids,
    [cmd::grid::commands] grid_row_positions,
    [cmd::grid::commands] grid_export,
    [cmd::grid::commands] date_range_chip,
    [cmd::grid::commands] zone_to_utc,
    [cmd::grid::commands] default_colour_rules,
    [cmd::row::commands] row_view,
    [cmd::row::commands] cell_value,
    [cmd::row::commands] around_totals,
    [cmd::row::commands] source_records,
    [cmd::row::commands] merged_page,
    [cmd::views::commands] views_list,
    [cmd::views::commands] views_matching,
    [cmd::views::commands] view_save,
    [cmd::views::commands] view_delete,
    [cmd::views::commands] view_apply,
    [cmd::views::commands] view_export,
    [cmd::views::commands] view_import,
    [cmd::record::commands] mark_set,
    [cmd::record::commands] mark_clear,
    [cmd::record::commands] tag_add,
    [cmd::record::commands] tag_remove,
    [cmd::record::commands] tags_list,
    [cmd::record::commands] note_add,
    [cmd::record::commands] note_delete,
    [cmd::record::commands] notes_list,
    [cmd::record::commands] entries_list,
    [cmd::record::commands] entry_get,
    [cmd::record::commands] entry_new,
    [cmd::record::commands] entry_edit,
    [cmd::record::commands] entry_status,
    [cmd::record::commands] entry_delete,
    [cmd::record::commands] rows_promote,
    [cmd::record::commands] rows_attach,
    [cmd::record::commands] evidence_detach,
    [cmd::record::commands] evidence_list,
    [cmd::record::commands] records_list,
    [cmd::record::commands] record_get,
    [cmd::record::commands] record_upsert,
    [cmd::record::commands] record_delete,
    [cmd::record::commands] record_merge,
    [cmd::record::commands] record_status,
    [cmd::record::commands] record_link,
    [cmd::record::commands] record_unlink,
    [cmd::record::commands] record_entries,
    [cmd::record::commands] entry_candidates,
    [cmd::record::commands] ioc_sightings,
    [cmd::record::commands] ioc_type_counts,
    [cmd::record::commands] logon_summary,
    [cmd::record::commands] history_list,
    [cmd::record::commands] export_timeline,
    [cmd::record::commands] export_workbook,
    [cmd::record::commands] export_report,
    [cmd::overview::commands] host_cards,
    [cmd::overview::commands] coverage,
    [cmd::overview::commands] attention,
    [cmd::find::commands] find_run,
    [cmd::find::commands] find_row_ids,
    [cmd::stack::commands] stack,
    [cmd::stack::commands] stack_sql,
    [cmd::stack::commands] stack_open_chips,
    [cmd::stack::commands] stack_export,
    [cmd::sql::commands] sql_run,
    [cmd::sql::commands] sql_check,
    [cmd::sql::commands] sql_export,
    [cmd::sql::commands] schema_describe,
    [cmd::notebook::commands] notebook_list,
    [cmd::notebook::commands] notebook_add,
    [cmd::notebook::commands] notebook_edit,
    [cmd::notebook::commands] notebook_move,
    [cmd::notebook::commands] notebook_remove,
    [cmd::notebook::commands] notebook_import,
    [cmd::notebook::commands] notebook_export,
    [cmd::settings::commands] settings_get,
    [cmd::settings::commands] settings_update,
    [cmd::settings::commands] recent_clear,
    [cmd::settings::commands] recent_remove,
    [cmd::processing::commands] processing_check_binary,
    [cmd::processing::commands] processing_found_binary,
    [cmd::processing::commands] processing_check_config,
    [cmd::processing::commands] processing_open,
    [cmd::processing::commands] processing_create_config_from_example,
    [cmd::processing::commands] processing_state,
    [cmd::processing::commands] processing_add,
    [cmd::processing::commands] processing_set_options,
    [cmd::processing::commands] processing_set_output,
    [cmd::processing::commands] processing_run_queue,
    [cmd::processing::commands] processing_cancel,
    [cmd::processing::commands] processing_retry,
    [cmd::processing::commands] processing_remove,
    [cmd::processing::commands] processing_log_tail,
    [cmd::processing::commands] processing_quit_confirmed,
    [cmd::tools::commands] tools_status,
    [cmd::tools::commands] tools_install,
    [cmd::tools::commands] tools_update_rules,
    [cmd::commands] query_cancel,
    [cmd::review::commands] review_queue,
    [cmd::review::commands] review_counts,
    [cmd::review::commands] review_accept,
    [cmd::review::commands] review_reject,
    [cmd::review::commands] proposal_show,
    [cmd::review::commands] batch_rows,
    [activity::commands] activity_list,
    [bridge::commands] bridge_status,
];
