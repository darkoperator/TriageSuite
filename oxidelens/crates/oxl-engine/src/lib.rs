//! The OxideLens engine: a case file over TriageSuite output.
//!
//! A case is one DuckDB database. The engine loads a run's CSV output into
//! it, keeps the analyst's marks, tags and notes beside the rows, and
//! answers the grid, timeline and search queries the CLI exposes. Evidence
//! and run output are only ever read; the case file is the one thing the
//! engine writes.

pub mod actor;
pub mod annot;
pub mod attention;
pub mod case;
pub mod catalog;
pub mod error;
pub mod filter;
pub mod listing;
pub mod load;
pub mod notebook;
pub mod overview;
pub mod query;
pub mod record;
pub mod review;
pub mod search;
pub mod time;
pub mod trace;
#[cfg(feature = "ts")]
pub mod ts;
pub mod view;

pub use actor::Actor;
pub use annot::{
    add_note, add_tag, clear_mark, clear_suspicious, delete_note, history, mark_counts,
    mark_malicious, mark_suspicious, marks, notes, remove_tag, row_detail, row_place, tags,
    HistoryRow, MarkCounts, MarkKind, MarkedRow, Note, RelationMarks, RowDetail, RowOutcome,
    RowPlace, RowStanding, TagInfo, AGENT_ROWS_PER_CALL, AGENT_TAG_PREFIX, MAX_NOTE, MAX_TAG,
};
pub use attention::{attention, CheckRun, CheckState, Finding, FindingOpen, Severity};
#[cfg(feature = "test-support")]
pub use attention::{attention_over, attention_paused};
pub use case::{
    display_zone, is_case_id, set_display_zone, Case, CaseInfo, CaseSize, CompactReport,
    CASE_FORMAT, CASE_MEMORY_LIMIT, CASE_SPILL_MAX,
};
pub use catalog::{
    column_comments, columns, declare_primary_time, declare_type, host_zones, relation, relations,
    set_primary_time, ColumnInfo, ColumnRole, HostZone, RelationInfo, RelationKind, SqlType,
    TimeSemantics, TypeOrigin,
};
pub use error::{EngineError, Result};
pub use filter::{compile_filter, parse_filter, FilterNode, Leaf, Op, SqlFragment, MARK_COLUMN};
pub use listing::Listing;
pub use load::{
    conversion_counts, load_file, load_run, load_run_with, load_traces, refuse_agent_load,
    relation_name_for_file, removal_preview, remove_source, sessions, sources, xlsx_cell_text,
    ConversionCount, FileOptions, LoadReport, LoadedRelation, LoadedTrace, RemovalPreview,
    RemoveReport, RunOptions, Session, SessionRelation, SkippedDataset, SourceInfo, Superseded,
    TraceFailure, TraceLoadReport, MAX_RELATION_NAME, MAX_TRACE_JSON_BYTES, MAX_XLSX_BYTES,
    MAX_XLSX_CELLS, MAX_XLSX_EXPANDED_BYTES,
};
pub use notebook::{
    fill, notebook_add, notebook_edit, notebook_export, notebook_import, notebook_list,
    notebook_move, notebook_remove, params_of, starter, starter_header, ImportReport, ImportSkip,
    NotebookQuery, NotebookSet, StarterHeader, MAX_NOTEBOOK_DESCRIPTION, MAX_NOTEBOOK_FILE_BYTES,
    MAX_NOTEBOOK_QUERIES, MAX_NOTEBOOK_TITLE,
};
pub use overview::{
    coverage, host_cards, Coverage, CoverageRow, HostCard, HostCards, HostCell, HostMarks,
    RunState, ToolRow,
};
#[cfg(feature = "test-support")]
pub use overview::{
    coverage_tested, host_cards_within, host_marks_relations_read, register_held_scan, ScanEvent,
};
pub use query::{
    anchor_of, around, count, describe, describe_case, describe_on, find, find_row_ids,
    group_filter, groups, histogram, left_out_note, merged_rows, page, query_sql, query_sql_on,
    query_sql_within, restore_insertion_order, sql_check, sql_export, stack, stack_export,
    stack_open_chips, stack_sql, AroundCount, Bucket, Cell, Described, DescribedCase,
    DescribedColumn, FindCommon, FindHit, FindMode, FindRequest, FindResult, FindRowIds, FindStep,
    GridQuery, GroupRow, Histogram, MarkState, MergedListing, MergedRow, MergedSource, Page,
    RowAnchor, SortKey, SqlCheck, SqlResult, Stack, StackMarks, StackOrder, StackRow, ValueKind,
    BUCKET_LADDER, CELL_CAP, DEFAULT_LIMIT, ENGINE_CELL_MAX, FIND_BREAKDOWN_CAP, MAX_LIMIT,
    MAX_VALUE, SQL_MEMORY_LIMIT, SQL_TEXT_MAX, SQL_TIME_LIMIT, SQL_TIME_LIMIT_MAX,
};
#[cfg(feature = "test-support")]
pub use query::{
    describe_case_bounded, find_accepted_chars, find_row_ids_tested, find_row_ids_with_cap,
    find_searched, find_unpruned, find_with_cap, insertion_order_off, merged_rows_with_cap,
    stack_open_chips_tested,
};
pub use record::{
    account_record, accounts, accounts_matching, accounts_ordered, attach_rows, candidates,
    delete_entry, delete_record, detach_row, edit_entry, entries, entry, entry_candidates,
    evidence, export_report, export_timeline_csv, export_workbook, guess_ioc_type, host_record,
    hosts, hosts_matching, hosts_ordered, ioc_record, ioc_sightings, ioc_type_counts, iocs, link,
    logon_summary, merge_records, new_entry, promote_rows, record_entries, set_entry_status,
    set_record_status, unlink, upsert_account, upsert_host, upsert_ioc, validate_attack_id,
    validate_ioc, validate_sid, AccountRecord, AccountSpec, Candidate, CandidateKey, Entry,
    EntryEdit, EntryLink, EntryOrder, EntryQuery, EntryStatus, Evidence, EvidenceStanding,
    HostRecord, HostSpec, IocQuery, IocRecord, IocSpec, IocType, IocTypeCount, LogonCount,
    LogonOutcome, LogonSummary, Privilege, PromoteOutcome, RecordKind, RecordOrder, RecordOrderBy,
    RecordStatus, Sightings, MAX_DESCRIPTION, MAX_IOC_VALUE, MAX_RECORD_LABEL, MAX_RECORD_NAME,
    MAX_RECORD_NOTE, MAX_TECHNIQUES, MAX_TITLE, TACTICS,
};
#[cfg(feature = "test-support")]
pub use record::{
    entry_candidates_held, export_report_before_rename, export_report_on_evidence,
    export_report_paused, export_timeline_csv_before_rename, export_timeline_csv_on_evidence,
    export_timeline_csv_paused, export_workbook_before_rename, export_workbook_on_evidence,
    export_workbook_paused, ioc_sightings_paused, take_evidence_statements,
    take_largest_evidence_read,
};
pub use review::{
    batch_accept, batch_list, batch_reject, batch_rows, mark_set_with_reason, proposal_accept,
    proposal_list, proposal_reject, proposal_show, proposal_withdraw, review_accept, review_counts,
    review_queue, review_reject, AgentBatch, BatchState, LinkPreview, Outcome, Proposal,
    ProposalKind, ProposalState, ReviewCounts, ReviewItem, ReviewKind, ReviewRef,
    MAX_LINK_PREVIEWS,
};
pub use search::{compile_search, parse_search, Search, SearchExpr, SearchOptions, Term};
pub use time::{now_iso, parse_utc_text};
pub use trace::{
    is_trace_relation, source_records, RecordMatch, SourceRecord, EVENT_RELATION, TRACE_RELATIONS,
};
#[cfg(feature = "test-support")]
pub use view::export_csv_checkpointed;
pub use view::{
    apply_view, around_totals, cell_value, check_export_target, count_view, create_export_partial,
    date_range_chip, default_colour_rules, delete_view, empty_columns, export_csv,
    export_csv_guarded, export_view, groups_view, histogram_view, import_view, match_count,
    matches, merged_view, page_view, row_ids_at, row_offset, row_positions, row_view, save_view,
    split_value, values, views, views_matching, zone_to_utc, AppliedView, CellValue, Chip,
    ChipOrigin, ColourRule, ColumnLayout, ColumnMeta, ExportReport, FieldView, GridCell,
    GridCounts, GridPage, GridState, GroupView, MatchPos, MatchingView, MergedView, PageOptions,
    Provenance, RowView, RuleColour, RuleScope, SavedView, SearchMode, SearchState, SkippedView,
    ValueCount, ValueOrder, ValuePart, ViewDoc, ViewKind, ViewListing, ViewWarning, WindowTotal,
    MAX_ACTION_ROWS, MAX_CHIPS, MAX_CHIP_ID, MAX_CHIP_LABEL, MAX_COLUMN_WIDTH, MAX_HIGHLIGHT,
    MAX_HIGHLIGHTS, MAX_PARTS, MAX_PIVOT_WINDOWS, MAX_RULES, MAX_RULE_NAME, MAX_VIEW_BYTES,
    MAX_VIEW_FILE_BYTES, MAX_VIEW_NAME, MAX_VIEW_PATTERN, MAX_WINDOW_SECONDS, MIN_COLUMN_WIDTH,
};
