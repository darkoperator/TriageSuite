// The only caller of Tauri's `invoke` and `listen`: nothing else imports `@tauri-apps/api/core` or `/event`. Screens
// use the typed wrappers at the bottom, one per command; the JSON shapes are the Rust types' serde shapes unchanged
// (`contract/generated/`, written by `cargo test -p oxl-app --test contract`). No rule lives in the front end.
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { AppEvent, Command, CommandArgs, CommandResult, EventPayload } from "./contract/generated/commands";
import type { ActivityRow } from "./contract/generated/ActivityRow";
import type { CandidateKey } from "./contract/generated/CandidateKey";
import type { MarkKind } from "./contract/generated/MarkKind";
import type { ItemOptions } from "./contract/generated/ItemOptions";
import type { OpenKind } from "./contract/generated/OpenKind";
import type { CaseChanged } from "./contract/generated/CaseChanged";
import type { DamagedSettings } from "./contract/generated/DamagedSettings";
import type { ProcessingChanged } from "./contract/generated/ProcessingChanged";
import type { QuitRequested } from "./contract/generated/QuitRequested";
import type { ToolsProgress } from "./contract/generated/ToolsProgress";
import type { EntryChanges } from "./contract/generated/EntryChanges";
import type { SqlType } from "./contract/generated/SqlType";
import type { TimeSemantics } from "./contract/generated/TimeSemantics";
import type { EntryQuery } from "./contract/generated/EntryQuery";
import type { EntryStatus } from "./contract/generated/EntryStatus";
import type { RecordKind } from "./contract/generated/RecordKind";
import type { RecordQuery } from "./contract/generated/RecordQuery";
import type { RecordSpec } from "./contract/generated/RecordSpec";
import type { RecordStatus } from "./contract/generated/RecordStatus";
import type { ReviewKind } from "./contract/generated/ReviewKind";
import type { ReviewRef } from "./contract/generated/ReviewRef";
import type { JsonValue } from "./contract/generated/serde_json/JsonValue";
import type { JobFinished } from "./contract/generated/JobFinished";
import type { JobStarted } from "./contract/generated/JobStarted";
import type { FileOptions } from "./contract/generated/FileOptions";
import type { FindProgress } from "./contract/generated/FindProgress";
import type { FindRequest } from "./contract/generated/FindRequest";
import type { GridState } from "./contract/generated/GridState";
import type { MergedSource } from "./contract/generated/MergedSource";
import type { PageOptions } from "./contract/generated/PageOptions";
import type { Settings } from "./contract/generated/Settings";
import type { StackOrder } from "./contract/generated/StackOrder";
import type { ValueOrder } from "./contract/generated/ValueOrder";
import type { ViewDoc } from "./contract/generated/ViewDoc";
import type { ViewKind } from "./contract/generated/ViewKind";

export type { Command } from "./contract/generated/commands";

/** What a command can reject with (the contract's `error.rs`): branch on `code`, show `message` through `displaySafe`. */
export const CMD_ERROR_CODES = [
  "not_found",
  "invalid",
  "refused",
  "case_locked",
  "needs_upgrade",
  "engine",
  "io",
  "internal",
  "no_case",
  "busy",
  "superseded",
  "interrupted",
  "suite_failed",
] as const;

export interface CmdError {
  code: (typeof CMD_ERROR_CODES)[number];
  message: string;
}

export function isCmdError(e: unknown): e is CmdError {
  if (typeof e !== "object" || e === null) return false;
  const o = e as Record<string, unknown>;
  return typeof o.code === "string" && (CMD_ERROR_CODES as readonly string[]).includes(o.code) && typeof o.message === "string";
}

/**
 * Runs one backend command. Rejects with a `CmdError` only: a command error comes through as it is, and anything else
 * Tauri or the webview rejects with (a string, an `Error`, an unknown code) becomes `internal`, keeping its message
 * when it has one.
 */
export async function call<T>(cmd: Command, args?: Record<string, unknown>): Promise<T> {
  try {
    // Dev-only mock backend (`npm run dev:mock`): `__OXL_MOCK__` is false in every other build, so the import is dropped.
    if (__OXL_MOCK__) return await (await import("./mock/backend")).mockCall<T>(cmd, args);
    return await invoke<T>(cmd, args);
  } catch (e) {
    if (isCmdError(e)) throw e;
    const message =
      typeof e === "object" && e !== null && typeof (e as Record<string, unknown>).message === "string"
        ? ((e as Record<string, unknown>).message as string)
        : String(e);
    const err: CmdError = { code: "internal", message };
    throw err;
  }
}

let queryCounter = 0;

/**
 * A fresh id for one query: the window's name for it, which `queryCancel` names and a stale answer is recognised by.
 * A counter and a random UUID, never a clock.
 */
export function newQueryId(): string {
  queryCounter += 1;
  const random =
    typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
      ? crypto.randomUUID()
      : Math.random().toString(16).slice(2) + Math.random().toString(16).slice(2);
  return `q${queryCounter}-${random}`;
}

// ---------------------------------------------------------------------------------------------------------- events

export type JobEvent = ({ phase: "started" } & JobStarted) | ({ phase: "finished" } & JobFinished);

async function on<E extends AppEvent>(event: E, f: (payload: EventPayload[E]) => void): Promise<() => void> {
  if (__OXL_MOCK__) return (await import("./mock/backend")).mockOn(event, f);
  return listen<EventPayload[E]>(event, (e) => f(e.payload));
}

/** The case changed (an open, a close or a write). Resolves to the function that stops listening. */
export function onCaseChanged(f: (p: CaseChanged) => void): Promise<() => void> {
  return on("case-changed", f);
}

/** A load or an export started or finished. Resolves to the function that stops listening. */
export async function onJob(f: (e: JobEvent) => void): Promise<() => void> {
  const stops = await Promise.all([
    on("job-started", (p) => f({ phase: "started", ...p })),
    on("job-finished", (p) => f({ phase: "finished", ...p })),
  ]);
  return () => stops.forEach((stop) => stop());
}

/**
 * A running find searched one more relation: its hits there. Draw one only while `queryId` is the find on screen.
 * Resolves to the function that stops listening.
 */
export function onFindProgress(f: (p: FindProgress) => void): Promise<() => void> {
  return on("find-progress", f);
}

/**
 * The bridge answered a request (ruling S10): its activity row, the row `activityList` would now list last. Its `args`
 * are untrusted. Resolves to the function that stops listening.
 */
export function onAgentActivity(f: (p: ActivityRow) => void): Promise<() => void> {
  return on("agent-activity", f);
}

/** The open case's processing queue changed: re-read it (`processingState`). Resolves to the function that stops listening. */
export function onProcessingChanged(f: (p: ProcessingChanged) => void): Promise<() => void> {
  return on("processing-changed", f);
}

/**
 * A `toolsInstall` or `toolsUpdateRules` got further: a line the suite printed, untrusted text. Resolves to the function
 * that stops listening.
 */
export function onToolsProgress(f: (p: ToolsProgress) => void): Promise<() => void> {
  return on("tools-progress", f);
}

/**
 * The window's close was held because the processing queue works (ruling PF5): ask the analyst, and on yes call
 * `processingQuitConfirmed`. Resolves to the function that stops listening.
 */
export function onProcessingQuitRequested(f: (p: QuitRequested) => void): Promise<() => void> {
  return on("processing-quit-requested", f);
}

/** Tauri's own event for files and folders dropped on the window (the webview's native drag and drop). */
export const DRAG_DROP_EVENT = "tauri://drag-drop";

/**
 * Paths dropped on the window from the file manager: what the operating system handed over, unchecked (the backend
 * checks each path it is given). Resolves to the function that stops listening.
 */
export async function onPathsDropped(f: (paths: string[]) => void): Promise<() => void> {
  const take = (payload: unknown) => {
    const paths = typeof payload === "object" && payload !== null ? (payload as Record<string, unknown>).paths : null;
    if (Array.isArray(paths)) f(paths.filter((p): p is string => typeof p === "string"));
  };
  if (__OXL_MOCK__) return (await import("./mock/backend")).mockOn(DRAG_DROP_EVENT as AppEvent, take as never);
  return listen<unknown>(DRAG_DROP_EVENT, (e) => take(e.payload));
}

/** The settings file was unreadable and the defaults are in use. */
export function onSettingsDamaged(f: (p: DamagedSettings) => void): Promise<() => void> {
  return on("settings-damaged", f);
}

// ------------------------------------------------------------------------------------------------------- commands
// One typed wrapper per command. Arguments go in the contract's order, then the `slot` a read fills, then its
// `queryId` (a fresh one unless the caller wants to cancel it by name). `satisfies CommandArgs[...]` makes the
// compiler check the argument names against the generated contract.

type Args<C extends Command> = CommandArgs[C];

// case
export const caseNew = (path: string, name: string) =>
  call<CommandResult["case_new"]>("case_new", { path, name } satisfies Args<"case_new">);
export const caseOpen = (path: string) => call<CommandResult["case_open"]>("case_open", { path } satisfies Args<"case_open">);
export const caseClose = () => call<CommandResult["case_close"]>("case_close");
export const caseSummary = (slot: string, queryId = newQueryId()) =>
  call<CommandResult["case_summary"]>("case_summary", { queryId, slot } satisfies Args<"case_summary">);

// loading
export const loadRun = (path: string) => call<CommandResult["load_run"]>("load_run", { path } satisfies Args<"load_run">);
export const loadFile = (path: string, options: FileOptions | null = null) =>
  call<CommandResult["load_file"]>("load_file", { path, options } satisfies Args<"load_file">);
/** Loads the trace in the folder `path`, or each trace in it. One that cannot be loaded is in `failed`, not an error. */
export const loadTrace = (path: string) => call<CommandResult["load_trace"]>("load_trace", { path } satisfies Args<"load_trace">);
/** What removing source `id` would touch: its path, its datasets and the annotations on its rows. Reads only. */
export const sourceRemovalPreview = (id: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["source_removal_preview"]>("source_removal_preview", { queryId, slot, id } satisfies Args<"source_removal_preview">);
/**
 * Removes source `id` from the case (a job, then `case-changed` with `sources`). `refused` while its rows carry
 * annotations and `confirmOrphans` is false. The file or run folder on disk is never touched.
 */
export const sourceRemove = (id: number, confirmOrphans: boolean) =>
  call<CommandResult["source_remove"]>("source_remove", { id, confirmOrphans } satisfies Args<"source_remove">);

// what the case holds
export const columns = (relation: string, slot: string, queryId = newQueryId()) =>
  call<CommandResult["columns"]>("columns", { queryId, slot, relation } satisfies Args<"columns">);
export const sessions = (slot: string, queryId = newQueryId()) =>
  call<CommandResult["sessions"]>("sessions", { queryId, slot } satisfies Args<"sessions">);
export const hostZones = (slot: string, queryId = newQueryId()) =>
  call<CommandResult["host_zones"]>("host_zones", { queryId, slot } satisfies Args<"host_zones">);
export const zoneNames = () => call<CommandResult["zone_names"]>("zone_names");
/** The IOC type the engine guesses for `value` (the I key preselects it; the analyst confirms), or null. No case needed. */
export const iocGuess = (value: string) => call<CommandResult["ioc_guess"]>("ioc_guess", { value } satisfies Args<"ioc_guess">);
/** The fourteen ATT&CK tactics an entry may name, in the engine's order. */
export const tactics = () => call<CommandResult["tactics"]>("tactics");
export const displayZoneSet = (zone: string) =>
  call<CommandResult["display_zone_set"]>("display_zone_set", { zone } satisfies Args<"display_zone_set">);
/** Declares a column's type and, for a timestamp, its zone; the engine refuses what it does not accept. */
export const columnDeclare = (relation: string, column: string, sqlType: SqlType, semantics: TimeSemantics | null) =>
  call<CommandResult["column_declare"]>("column_declare", { relation, column, sqlType, semantics } satisfies Args<"column_declare">);
/**
 * Makes `column` (a typed timestamp) the relation's primary time, or clears it with null. Given a type (and zone), the
 * column is declared first in the same write: a refusal of either part writes nothing (ruling R-12c).
 */
export const primaryTimeSet = (relation: string, column: string | null, sqlType: SqlType | null = null, semantics: TimeSemantics | null = null) =>
  call<CommandResult["primary_time_set"]>("primary_time_set", { relation, column, sqlType, semantics } satisfies Args<"primary_time_set">);

// the grid
export const gridPage = (
  state: GridState, limit: number, offset: number, options: PageOptions, slot: string, queryId = newQueryId(),
) => call<CommandResult["grid_page"]>("grid_page", { queryId, slot, state, limit, offset, options } satisfies Args<"grid_page">);
export const gridCounts = (state: GridState, slot: string, queryId = newQueryId()) =>
  call<CommandResult["grid_counts"]>("grid_counts", { queryId, slot, state } satisfies Args<"grid_counts">);
export const gridGroups = (
  state: GridState, by: string[], parent: Array<string | null>, limit: number, offset: number, zone: string,
  slot: string, queryId = newQueryId(),
) =>
  call<CommandResult["grid_groups"]>(
    "grid_groups", { queryId, slot, state, by, parent, limit, offset, zone } satisfies Args<"grid_groups">,
  );
export const gridHistogram = (
  state: GridState, column: string | null, maxBuckets: number, zone: string, slot: string, queryId = newQueryId(),
) =>
  call<CommandResult["grid_histogram"]>(
    "grid_histogram", { queryId, slot, state, column, maxBuckets, zone } satisfies Args<"grid_histogram">,
  );
export const gridValues = (
  state: GridState, column: string, exceptChips: string[], contains: string | null, order: ValueOrder,
  limit: number, offset: number, slot: string, queryId = newQueryId(),
) =>
  call<CommandResult["grid_values"]>(
    "grid_values", { queryId, slot, state, column, exceptChips, contains, order, limit, offset } satisfies Args<"grid_values">,
  );
export const gridEmptyColumns = (state: GridState, slot: string, queryId = newQueryId()) =>
  call<CommandResult["grid_empty_columns"]>("grid_empty_columns", { queryId, slot, state } satisfies Args<"grid_empty_columns">);
/** Forward: the matches after `from` (all when null), nearest first; backward: those before it, nearest first. */
export const gridMatches = (state: GridState, from: number | null, backward: boolean, limit: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["grid_matches"]>("grid_matches", { queryId, slot, state, from, backward, limit } satisfies Args<"grid_matches">);
export const gridMatchCount = (state: GridState, slot: string, queryId = newQueryId()) =>
  call<CommandResult["grid_match_count"]>("grid_match_count", { queryId, slot, state } satisfies Args<"grid_match_count">);
/** The row's place in what `state` shows (its offset in the state's order), or null when `state` leaves it out. */
export const gridRowOffset = (state: GridState, rowId: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["grid_row_offset"]>("grid_row_offset", { queryId, slot, state, rowId } satisfies Args<"grid_row_offset">);
/** The row ids at the inclusive index ranges of `state`'s order, in that order; at most 10,000 rows, else `invalid`. */
export const gridRowIds = (state: GridState, ranges: Array<[number, number]>, slot: string, queryId = newQueryId()) =>
  call<CommandResult["grid_row_ids"]>("grid_row_ids", { queryId, slot, state, ranges } satisfies Args<"grid_row_ids">);
/** Each id with its index in `state`'s order now, or null when `state` no longer shows it. */
export const gridRowPositions = (state: GridState, ids: number[], slot: string, queryId = newQueryId()) =>
  call<CommandResult["grid_row_positions"]>("grid_row_positions", { queryId, slot, state, ids } satisfies Args<"grid_row_positions">);
export const gridExport = (
  state: GridState, path: string, zoneTimes: string | null, slot: string, queryId = newQueryId(),
) => call<CommandResult["grid_export"]>("grid_export", { queryId, slot, state, path, zoneTimes } satisfies Args<"grid_export">);
export const dateRangeChip = (
  relation: string, column: string, from: string | null, to: string | null, zone: string, slot: string,
  queryId = newQueryId(),
) =>
  call<CommandResult["date_range_chip"]>(
    "date_range_chip", { queryId, slot, relation, column, from, to, zone } satisfies Args<"date_range_chip">,
  );
/**
 * A wall time typed on `zone`'s clock as UTC text, by the date-range chip's own conversion; `end` gives the last instant
 * of that second (the chip's upper bound, made inclusive). A time the clock showed twice or skipped is refused.
 */
export const zoneToUtc = (text: string, zone: string, end: boolean, slot: string, queryId = newQueryId()) =>
  call<CommandResult["zone_to_utc"]>("zone_to_utc", { queryId, slot, text, zone, end } satisfies Args<"zone_to_utc">);
export const defaultColourRules = (relation: string, slot: string, queryId = newQueryId()) =>
  call<CommandResult["default_colour_rules"]>(
    "default_colour_rules", { queryId, slot, relation } satisfies Args<"default_colour_rules">,
  );

// one row
export const rowView = (rowId: number, zone: string, slot: string, queryId = newQueryId()) =>
  call<CommandResult["row_view"]>("row_view", { queryId, slot, rowId, zone } satisfies Args<"row_view">);
export const cellValue = (rowId: number, column: string, slot: string, queryId = newQueryId()) =>
  call<CommandResult["cell_value"]>("cell_value", { queryId, slot, rowId, column } satisfies Args<"cell_value">);
export const aroundTotals = (rowId: number, windows: number[], slot: string, queryId = newQueryId()) =>
  call<CommandResult["around_totals"]>("around_totals", { queryId, slot, rowId, windows } satisfies Args<"around_totals">);
export const sourceRecords = (rowId: number, limit: number, offset: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["source_records"]>("source_records", { queryId, slot, rowId, limit, offset } satisfies Args<"source_records">);
export const mergedPage = (
  source: MergedSource, limit: number, offset: number, zone: string, slot: string, queryId = newQueryId(),
) => call<CommandResult["merged_page"]>("merged_page", { queryId, slot, source, limit, offset, zone } satisfies Args<"merged_page">);

// saved views and presets
export const viewsList = (relation: string | null, limit: number, offset: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["views_list"]>("views_list", { queryId, slot, relation, limit, offset } satisfies Args<"views_list">);
/** The views and presets that match at least one relation of the case, each with the relations it matches. */
export const viewsMatching = (limit: number, offset: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["views_matching"]>("views_matching", { queryId, slot, limit, offset } satisfies Args<"views_matching">);
export const viewSave =(name: string, kind: ViewKind, pattern: string, doc: ViewDoc) =>
  call<CommandResult["view_save"]>("view_save", { name, kind, pattern, doc } satisfies Args<"view_save">);
export const viewDelete = (id: number) => call<CommandResult["view_delete"]>("view_delete", { id } satisfies Args<"view_delete">);
export const viewApply = (id: number, relation: string, slot: string, queryId = newQueryId()) =>
  call<CommandResult["view_apply"]>("view_apply", { queryId, slot, id, relation } satisfies Args<"view_apply">);
export const viewExport = (id: number, path: string, slot: string, queryId = newQueryId()) =>
  call<CommandResult["view_export"]>("view_export", { queryId, slot, id, path } satisfies Args<"view_export">);
export const viewImport = (path: string) => call<CommandResult["view_import"]>("view_import", { path } satisfies Args<"view_import">);

// marks, tags and notes on rows (writes: `case-changed` with `marks`, `tags` or `notes`)
/** S (Suspicious) or X (`kind` "malicious"): each row marked, or why not. At most 10,000 rows (`gridRowIds` resolves a selection). */
export const markSet = (rows: number[], kind: MarkKind = "suspicious") =>
  call<CommandResult["mark_set"]>("mark_set", (kind === "suspicious" ? { rows } : { rows, kind }) satisfies Args<"mark_set">);
/** U: each row's stored mark, Suspicious or Malicious, cleared, or why not. */
export const markClear = (rows: number[]) =>
  call<CommandResult["mark_clear"]>("mark_clear", { rows } satisfies Args<"mark_clear">);
export const tagAdd = (rows: number[], tag: string) =>
  call<CommandResult["tag_add"]>("tag_add", { rows, tag } satisfies Args<"tag_add">);
export const tagRemove = (rows: number[], tag: string) =>
  call<CommandResult["tag_remove"]>("tag_remove", { rows, tag } satisfies Args<"tag_remove">);
export const tagsList = (limit: number, offset: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["tags_list"]>("tags_list", { queryId, slot, limit, offset } satisfies Args<"tags_list">);
export const noteAdd = (rowId: number, text: string) =>
  call<CommandResult["note_add"]>("note_add", { rowId, text } satisfies Args<"note_add">);
export const noteDelete = (id: number) => call<CommandResult["note_delete"]>("note_delete", { id } satisfies Args<"note_delete">);
export const notesList = (rowId: number, limit: number, offset: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["notes_list"]>("notes_list", { queryId, slot, rowId, limit, offset } satisfies Args<"notes_list">);

// timeline entries and their evidence (writes: `case-changed` with `entries`, and `marks` and `records` when evidence
// or a review moves them)
/** The live entries `query` selects, in the Timeline's order: by time, the undated ("needs a time") last. */
export const entriesList = (query: EntryQuery, limit: number, offset: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["entries_list"]>("entries_list", { queryId, slot, query, limit, offset } satisfies Args<"entries_list">);
export const entryGet = (id: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["entry_get"]>("entry_get", { queryId, slot, id } satisfies Args<"entry_get">);
/** A new entry; `edit.title` is required, every other field `null` for none. */
export const entryNew = (edit: EntryChanges) => call<CommandResult["entry_new"]>("entry_new", { edit } satisfies Args<"entry_new">);
/** Changes only the fields `edit` gives; `null` leaves a field as it is (a time the evidence gave stays the row's). */
export const entryEdit = (id: number, edit: EntryChanges) =>
  call<CommandResult["entry_edit"]>("entry_edit", { id, edit } satisfies Args<"entry_edit">);
export const entryStatus = (id: number, status: EntryStatus) =>
  call<CommandResult["entry_status"]>("entry_status", { id, status } satisfies Args<"entry_status">);
export const entryDelete = (id: number) =>
  call<CommandResult["entry_delete"]>("entry_delete", { id } satisfies Args<"entry_delete">);
/** M: an entry per row, timed by the row when it gives a UTC time; a row already evidence answers its entry. */
export const rowsPromote = (rows: number[]) =>
  call<CommandResult["rows_promote"]>("rows_promote", { rows } satisfies Args<"rows_promote">);
/** A: the rows attached to entry `entryId` as evidence, linking each row's host. */
export const rowsAttach = (entryId: number, rows: number[]) =>
  call<CommandResult["rows_attach"]>("rows_attach", { entryId, rows } satisfies Args<"rows_attach">);
export const evidenceDetach = (entryId: number, rowId: number) =>
  call<CommandResult["evidence_detach"]>("evidence_detach", { entryId, rowId } satisfies Args<"evidence_detach">);
/** Up to `limit` of the rows attached to the entry from `offset`, each re-checked against the case (`standing`). */
export const evidenceList = (entryId: number, limit: number, offset: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["evidence_list"]>("evidence_list", { queryId, slot, entryId, limit, offset } satisfies Args<"evidence_list">);

// host, account and IOC records (writes: `case-changed` with `records`, and `entries` when the Timeline shows it)
/** The live records of `query.kind`, each tagged with its kind; IOCs narrowed by type, tool and text. */
export const recordsList = (query: RecordQuery, limit: number, offset: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["records_list"]>("records_list", { queryId, slot, query, limit, offset } satisfies Args<"records_list">);
/** One record, a deleted one too (`deleted` says so). */
export const recordGet = (kind: RecordKind, id: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["record_get"]>("record_get", { queryId, slot, kind, id } satisfies Args<"record_get">);
/** A new record (`spec.id` null), or every field of record `spec.id`. */
export const recordUpsert = (spec: RecordSpec) =>
  call<CommandResult["record_upsert"]>("record_upsert", { spec } satisfies Args<"record_upsert">);
export const recordDelete = (kind: RecordKind, id: number) =>
  call<CommandResult["record_delete"]>("record_delete", { kind, id } satisfies Args<"record_delete">);
/** Every entry linked to record `fromId` ends linked to `intoId`, and `fromId` is deleted. */
export const recordMerge = (kind: RecordKind, fromId: number, intoId: number) =>
  call<CommandResult["record_merge"]>("record_merge", { kind, fromId, intoId } satisfies Args<"record_merge">);
export const recordStatus = (kind: RecordKind, id: number, status: RecordStatus) =>
  call<CommandResult["record_status"]>("record_status", { kind, id, status } satisfies Args<"record_status">);
export const recordLink = (entryId: number, kind: RecordKind, recordId: number) =>
  call<CommandResult["record_link"]>("record_link", { entryId, kind, recordId } satisfies Args<"record_link">);
export const recordUnlink = (entryId: number, kind: RecordKind, recordId: number) =>
  call<CommandResult["record_unlink"]>("record_unlink", { entryId, kind, recordId } satisfies Args<"record_unlink">);
/** The live entries linked to a record, in the Timeline's order. */
export const recordEntries = (kind: RecordKind, id: number, limit: number, offset: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["record_entries"]>("record_entries", { queryId, slot, kind, id, limit, offset } satisfies Args<"record_entries">);

// reads over a row, an IOC, an account, the history
/**
 * A page of the accounts and IOCs every evidence row of an entry names, each once, the row attached first naming it, in
 * the order of their record keys: the first `limit`, or with `after` the first `limit` past that key (*Show more* sends
 * the last candidate shown); `truncated` when more follow. One read over all of the entry's evidence,
 * not one per row.
 */
export const entryCandidates = (entryId: number, limit: number, after: CandidateKey | null, slot: string, queryId = newQueryId()) =>
  call<CommandResult["entry_candidates"]>("entry_candidates", { queryId, slot, entryId, limit, after } satisfies Args<"entry_candidates">);
/** The slot a sightings sweep runs on, one IOC at a time, so a newer sweep supersedes the older (S5). */
export const SIGHTINGS_SLOT = "sightings";
/** Where an IOC's value occurs in the loaded data: computed each time, never stored. Cancellable by its query id. */
export const iocSightings = (id: number, slot: string = SIGHTINGS_SLOT, queryId = newQueryId()) =>
  call<CommandResult["ioc_sightings"]>("ioc_sightings", { queryId, slot, id } satisfies Args<"ioc_sightings">);
/** Every IOC type, in the engine's order, with how many live IOCs it holds: one read for the whole type strip. */
export const iocTypeCounts = (slot: string, queryId = newQueryId()) =>
  call<CommandResult["ioc_type_counts"]>("ioc_type_counts", { queryId, slot } satisfies Args<"ioc_type_counts">);
/** An account's logons by host, type and outcome, each with the filter document that opens its rows. */
export const logonSummary = (id: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["logon_summary"]>("logon_summary", { queryId, slot, id } satisfies Args<"logon_summary">);
/** History rows, newest first: all, of one target kind, or of one target (`targetKind` and `targetId`). */
export const historyList = (
  targetKind: string | null, targetId: string | null, limit: number, offset: number, slot: string, queryId = newQueryId(),
) =>
  call<CommandResult["history_list"]>(
    "history_list", { queryId, slot, targetKind, targetId, limit, offset } satisfies Args<"history_list">,
  );

// the record exports: each a read and a job (`job-started`, `job-finished`), cancelled by its query id
export const exportTimeline = (path: string, slot: string, queryId = newQueryId()) =>
  call<CommandResult["export_timeline"]>("export_timeline", { queryId, slot, path } satisfies Args<"export_timeline">);
export const exportWorkbook = (path: string, slot: string, queryId = newQueryId()) =>
  call<CommandResult["export_workbook"]>("export_workbook", { queryId, slot, path } satisfies Args<"export_workbook">);
export const exportReport = (path: string, slot: string, queryId = newQueryId()) =>
  call<CommandResult["export_report"]>("export_report", { queryId, slot, path } satisfies Args<"export_report">);

// the Overview: whole-case summaries, bounded by the engine (`truncated` with the total when cut), times in `zone`
export const hostCards = (zone: string, slot: string, queryId = newQueryId()) =>
  call<CommandResult["host_cards"]>("host_cards", { queryId, slot, zone } satisfies Args<"host_cards">);
export const coverage = (zone: string, slot: string, queryId = newQueryId()) =>
  call<CommandResult["coverage"]>("coverage", { queryId, slot, zone } satisfies Args<"coverage">);
/** Every Needs-attention check: ran (with findings), not run (saying why), or failed. */
export const attention = (zone: string, slot: string, queryId = newQueryId()) =>
  call<CommandResult["attention"]>("attention", { queryId, slot, zone } satisfies Args<"attention">);

// Find everywhere
/**
 * Finds `request.value` in every relation, each hit's times also shown in `zone`. `find-progress` arrives after each
 * relation (`onFindProgress`, keyed by this call's `queryId`, with `searched` of `total`), then this answers the
 * whole result. Cancelled by its query id, it still answers what it
 * found, with `cancelled: true`.
 */
export const findRun = (request: FindRequest, zone: string, slot: string, queryId = newQueryId()) =>
  call<CommandResult["find_run"]>("find_run", { queryId, slot, request, zone } satisfies Args<"find_run">);
/** The ids of every row the find finds, each once; more than `cap` is `invalid` naming the count (mark all hits). */
export const findRowIds = (request: FindRequest, cap: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["find_row_ids"]>("find_row_ids", { queryId, slot, request, cap } satisfies Args<"find_row_ids">);

// Stack
/** A page of the stack, each combination's times also shown in `zone`. */
export const stack = (
  state: GridState, by: string[], order: StackOrder, limit: number, offset: number, zone: string, slot: string,
  queryId = newQueryId(),
) => call<CommandResult["stack"]>("stack", { queryId, slot, state, by, order, limit, offset, zone } satisfies Args<"stack">);
/** The stack as one SELECT the analyst can keep and run: every combination, in the stack's order. */
export const stackSql = (state: GridState, by: string[], order: StackOrder, slot: string, queryId = newQueryId()) =>
  call<CommandResult["stack_sql"]>("stack_sql", { queryId, slot, state, by, order } satisfies Args<"stack_sql">);
/** The chips that open exactly the rows of one combination (its `key`); `not_found` once the rows have changed. */
export const stackOpenChips = (state: GridState, by: string[], key: string, slot: string, queryId = newQueryId()) =>
  call<CommandResult["stack_open_chips"]>("stack_open_chips", { queryId, slot, state, by, key } satisfies Args<"stack_open_chips">);
/** Every combination to a CSV file: a read and a job (`job-started`, `job-finished`), cancelled by its query id. */
export const stackExport = (
  state: GridState, by: string[], order: StackOrder, path: string, slot: string, queryId = newQueryId(),
) => call<CommandResult["stack_export"]>("stack_export", { queryId, slot, state, by, order, path } satisfies Args<"stack_export">);

// SQL: one read-only SELECT, its `[placeholders]` filled from `params` by the engine first
/** A page of the query's rows; `timeLimitSeconds` null for the engine's default. Cancelled by its query id. */
export const sqlRun = (
  sql: string, params: Record<string, string>, limit: number, offset: number, timeLimitSeconds: number | null,
  slot: string, queryId = newQueryId(),
) =>
  call<CommandResult["sql_run"]>(
    "sql_run", { queryId, slot, sql, params, limit, offset, timeLimitSeconds } satisfies Args<"sql_run">,
  );
/** Whether the text would run, and why not (with where, when DuckDB says), running nothing. */
export const sqlCheck = (sql: string, slot: string, queryId = newQueryId()) =>
  call<CommandResult["sql_check"]>("sql_check", { queryId, slot, sql } satisfies Args<"sql_check">);
/** Every row of the query to a CSV file: a read and a job, cancelled by its query id. */
export const sqlExport = (sql: string, params: Record<string, string>, path: string, slot: string, queryId = newQueryId()) =>
  call<CommandResult["sql_export"]>("sql_export", { queryId, slot, sql, params, path } satisfies Args<"sql_export">);
/** Every relation view and case table with the columns a query can name, for completion. */
export const schemaDescribe = (slot: string, queryId = newQueryId()) =>
  call<CommandResult["schema_describe"]>("schema_describe", { queryId, slot } satisfies Args<"schema_describe">);

// the notebook (writes: `case-changed` with `notebook`; renaming, reordering, editing and removing are the analyst's)
/** The starter set (read-only), then the case's own queries by position. `stack` marks the ready-made stacks (Takajo's). */
export const notebookList = (slot: string, queryId = newQueryId()) =>
  call<CommandResult["notebook_list"]>("notebook_list", { queryId, slot } satisfies Args<"notebook_list">);
/** Adds a query after the case's last; its id. The SQL is kept as text, not run. */
export const notebookAdd = (title: string, sql: string, description: string) =>
  call<CommandResult["notebook_add"]>("notebook_add", { title, sql, description } satisfies Args<"notebook_add">);
/** Changes a case query's title, SQL or description; null leaves one as it is. */
export const notebookEdit = (id: number, title: string | null, sql: string | null, description: string | null) =>
  call<CommandResult["notebook_edit"]>("notebook_edit", { id, title, sql, description } satisfies Args<"notebook_edit">);
/** Moves a case query to `position` among the case's queries, from 0. */
export const notebookMove = (id: number, position: number) =>
  call<CommandResult["notebook_move"]>("notebook_move", { id, position } satisfies Args<"notebook_move">);
export const notebookRemove = (id: number) =>
  call<CommandResult["notebook_remove"]>("notebook_remove", { id } satisfies Args<"notebook_remove">);
/** Adds a notebook file's queries after the case's own: how many, and each skipped with why. */
export const notebookImport = (path: string) =>
  call<CommandResult["notebook_import"]>("notebook_import", { path } satisfies Args<"notebook_import">);
/** Writes the case's queries to a notebook file; how many. A read (no `case-changed`), cancelled by its query id. */
export const notebookExport = (path: string, slot: string, queryId = newQueryId()) =>
  call<CommandResult["notebook_export"]>("notebook_export", { queryId, slot, path } satisfies Args<"notebook_export">);

// settings
export const settingsGet =() => call<CommandResult["settings_get"]>("settings_get");
/** Saves the whole settings object; the backend keeps its own `recent` list whatever this one holds. */
export const settingsUpdate = (settings: Settings) =>
  call<CommandResult["settings_update"]>("settings_update", { settings } satisfies Args<"settings_update">);
/** Forgets every recent case (the list is the backend's). */
export const recentClear = () => call<CommandResult["recent_clear"]>("recent_clear");
/** Forgets one recent case. */
export const recentRemove = (path: string) =>
  call<CommandResult["recent_remove"]>("recent_remove", { path } satisfies Args<"recent_remove">);

// processing checks
/** What the TriageSuite binary at `path` says about itself: ok, too old, or why it could not say. */
export const processingCheckBinary = (path: string) =>
  call<CommandResult["processing_check_binary"]>("processing_check_binary", { path } satisfies Args<"processing_check_binary">);
/** The TriageSuite installed on this machine, whatever the settings name; null when there is none this app can run. */
export const processingFoundBinary = () => call<CommandResult["processing_found_binary"]>("processing_found_binary");
/**
 * The suite's `config check` of `config` under `profile`; with no config, of the suite's defaults, which only a binary
 * whose `BinaryCheck.tools` is true can check. Rejects with `suite_failed` (in `CMD_ERROR_CODES`) when the
 * binary gave no report: it could not be started, did not answer in time, or printed something else.
 */
export const processingCheckConfig = (binary: string, config: string | null, profile: string | null) =>
  call<CommandResult["processing_check_config"]>(
    "processing_check_config",
    { binary, config, profile } satisfies Args<"processing_check_config">,
  );
/**
 * Opens the configured TOML (`config`) in the OS editor, or item `id`'s `out/process_logs` (`process_logs`) in the
 * file manager. The window names what to open, never a path: the backend resolves it and refuses one not on disk.
 */
export const processingOpen = (kind: OpenKind, id: number | null) =>
  call<CommandResult["processing_open"]>("processing_open", { kind, id } satisfies Args<"processing_open">);
/** Writes the public example TOML to `path`, a new file; refuses (`refused`) a file that is already there. */
export const processingCreateConfigFromExample = (path: string) =>
  call<CommandResult["processing_create_config_from_example"]>(
    "processing_create_config_from_example",
    { path } satisfies Args<"processing_create_config_from_example">,
  );

// the processing queue (the open case's): every change is announced as `processing-changed`, after which the window
// re-reads `processingState`
/** The open case's queue; empty with no case open. */
export const processingState = () => call<CommandResult["processing_state"]>("processing_state");
/** Adds captures to the queue, each validated by the suite; adding does not start the queue. */
export const processingAdd = (paths: string[]) =>
  call<CommandResult["processing_add"]>("processing_add", { paths } satisfies Args<"processing_add">);
/** Sets an item's run options; empty text is no value. */
export const processingSetOptions = (id: number, options: ItemOptions) =>
  call<CommandResult["processing_set_options"]>("processing_set_options", { id, options } satisfies Args<"processing_set_options">);
/** Makes `parent` the folder the open case's runs go under. */
export const processingSetOutput = (parent: string) =>
  call<CommandResult["processing_set_output"]>("processing_set_output", { parent } satisfies Args<"processing_set_output">);
/** Starts the queue: one item at a time, until none is queued. */
export const processingRunQueue = () => call<CommandResult["processing_run_queue"]>("processing_run_queue");
/** Cancels a queued or running item; nothing it ran is added to the case. */
export const processingCancel = (id: number) =>
  call<CommandResult["processing_cancel"]>("processing_cancel", { id } satisfies Args<"processing_cancel">);
/** Runs an item again into a fresh folder and starts the queue; `failedOnly` reruns only the failed in-process tools. */
export const processingRetry = (id: number, failedOnly: boolean) =>
  call<CommandResult["processing_retry"]>("processing_retry", { id, failedOnly } satisfies Args<"processing_retry">);
/** Removes an item that is not being processed; its folder stays on disk. */
export const processingRemove = (id: number) =>
  call<CommandResult["processing_remove"]>("processing_remove", { id } satisfies Args<"processing_remove">);
/** The last 256 KiB of an item's run log. */
export const processingLogTail = (id: number) =>
  call<CommandResult["processing_log_tail"]>("processing_log_tail", { id } satisfies Args<"processing_log_tail">);
/** The analyst confirmed quitting while the queue works: the run is cancelled and the app exits once it has ended. */
export const processingQuitConfirmed = () => call<CommandResult["processing_quit_confirmed"]>("processing_quit_confirmed");

// Hayabusa and Takajo, for a binary whose `BinaryCheck.tools` is true; for another these reject with `suite_failed`, as
// when the suite gave no report. A tool that failed and a zip that was refused are in the report, with the reason.
// One install or rules update runs at a time: another is refused `busy`.
/** Which tools a run without a config would use, and the latest versions. */
export const toolsStatus = (binary: string) =>
  call<CommandResult["tools_status"]>("tools_status", { binary } satisfies Args<"tools_status">);
/** Installs or updates both tools: from GitHub when `from` is null, otherwise from those zips alone. An empty list is refused. */
export const toolsInstall = (binary: string, from: string[] | null) =>
  call<CommandResult["tools_install"]>("tools_install", { binary, from } satisfies Args<"tools_install">);
/** Updates the installed Hayabusa's rules, from GitHub when `from` is null, otherwise from that archive. */
export const toolsUpdateRules = (binary: string, from: string | null) =>
  call<CommandResult["tools_update_rules"]>("tools_update_rules", { binary, from } satisfies Args<"tools_update_rules">);

// cancelling
export const queryCancel = (queryIds: string[]) =>
  call<CommandResult["query_cancel"]>("query_cancel", { queryIds } satisfies Args<"query_cancel">);

// the review queue (rulings S6–S8): what an agent added or proposed, waiting for the analyst. *Open rows* on an entry or
// a batch is `mergedPage` with `{ entry: { id } }` or `{ batch: { id } }`.
/** A page of the queue, oldest first: only items of `kind`, and only those `agent` made (`claude` or `agent:claude`), when given. */
export const reviewQueue = (
  kind: ReviewKind | null, agent: string | null, limit: number, offset: number, slot: string, queryId = newQueryId(),
) => call<CommandResult["review_queue"]>("review_queue", { queryId, slot, kind, agent, limit, offset } satisfies Args<"review_queue">);
/** How many items of each kind the queue holds. */
export const reviewCounts = (slot: string, queryId = newQueryId()) =>
  call<CommandResult["review_counts"]>("review_counts", { queryId, slot } satisfies Args<"review_counts">);
/**
 * Accepts an item as the analyst; for an edit's proposal, `editedAfter` is the analyst's own values (Accept and edit),
 * sent as JSON text, which the backend refuses `invalid` past 128 KiB before it parses it. The item as it now is. A
 * write: `case-changed` names `entries`, `marks`, `records` and `review`.
 */
export const reviewAccept = (item: ReviewRef, editedAfter: JsonValue | null = null) =>
  call<CommandResult["review_accept"]>(
    "review_accept",
    { item, editedAfter: editedAfter === null ? null : JSON.stringify(editedAfter) } satisfies Args<"review_accept">,
  );
/** Rejects an item as the analyst: an entry or record deleted, a batch's marks cleared, a proposal not applied. */
export const reviewReject = (item: ReviewRef) =>
  call<CommandResult["review_reject"]>("review_reject", { item } satisfies Args<"review_reject">);
/** A proposal: the change it asks for, before and after; `after` is the agent's words. */
export const proposalShow = (id: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["proposal_show"]>("proposal_show", { queryId, slot, id } satisfies Args<"proposal_show">);
/** A page of the rows a mark batch still marks for its agent, by row id. */
export const batchRows = (id: number, limit: number, offset: number, slot: string, queryId = newQueryId()) =>
  call<CommandResult["batch_rows"]>("batch_rows", { queryId, slot, id, limit, offset } satisfies Args<"batch_rows">);

// the agent bridge
/** The newest `limit` requests the bridge answered this session (at most 500), newest last. */
export const activityList = (limit: number) =>
  call<CommandResult["activity_list"]>("activity_list", { limit } satisfies Args<"activity_list">);
/** Whether the bridge serves the open case, and which agent works. */
export const bridgeStatus = () => call<CommandResult["bridge_status"]>("bridge_status");
