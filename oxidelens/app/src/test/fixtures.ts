// Typed access to the recorded command answers (fixtures/*.json, recorded by `cargo test -p oxl-app --test
// record_fixtures -- --ignored` from a synthetic two-host case). Every call returns a fresh deep copy, safe to edit
// into a variant.
//
// The shape check is the compiler's, not a hand-kept key list: `copy<G>(json)` only accepts a JSON module whose
// inferred type (every element of every array included) is assignable to the generated type `G` with its string
// literals widened to `string` (JSON modules infer `string`, never a literal). A field the generated type requires
// and some fixture lacks, anywhere, fails `tsc` (so `npm run build`, which type-checks the test files too). Run the
// recorder again after a contract change.
import type { Candidate } from "../contract/generated/Candidate";
import type { CandidateKey } from "../contract/generated/CandidateKey";
import type { CaseSummary } from "../contract/generated/CaseSummary";
import type { CheckRun } from "../contract/generated/CheckRun";
import type { Chip } from "../contract/generated/Chip";
import type { Coverage } from "../contract/generated/Coverage";
import type { FindRequest } from "../contract/generated/FindRequest";
import type { FindResult } from "../contract/generated/FindResult";
import type { MergedView } from "../contract/generated/MergedView";
import type { HostCards } from "../contract/generated/HostCards";
import type { ImportReport } from "../contract/generated/ImportReport";
import type { NotebookQuery } from "../contract/generated/NotebookQuery";
import type { SchemaListing } from "../contract/generated/SchemaListing";
import type { SqlCheck } from "../contract/generated/SqlCheck";
import type { SqlResult } from "../contract/generated/SqlResult";
import type { Stack } from "../contract/generated/Stack";
import type { GridCounts } from "../contract/generated/GridCounts";
import type { GridState } from "../contract/generated/GridState";
import type { StackOrder } from "../contract/generated/StackOrder";
import type { GridPage } from "../contract/generated/GridPage";
import type { GroupView } from "../contract/generated/GroupView";
import type { Histogram } from "../contract/generated/Histogram";
import type { HostZone } from "../contract/generated/HostZone";
import type { Listing } from "../contract/generated/Listing";
import type { MergedListing } from "../contract/generated/MergedListing";
import type { FindRowIds } from "../contract/generated/FindRowIds";
import type { RowView } from "../contract/generated/RowView";
import type { SavedView } from "../contract/generated/SavedView";
import type { Session } from "../contract/generated/Session";
import type { ValueCount } from "../contract/generated/ValueCount";
import type { ColumnMeta } from "../contract/generated/ColumnMeta";
import type { RelationInfo } from "../contract/generated/RelationInfo";
import type { Proposal } from "../contract/generated/Proposal";
import type { ReviewCounts } from "../contract/generated/ReviewCounts";
import type { ReviewItem } from "../contract/generated/ReviewItem";
import type { ReviewRef } from "../contract/generated/ReviewRef";
import type { JsonValue } from "../contract/generated/serde_json/JsonValue";
import type { ViewListing } from "../contract/generated/ViewListing";
import attentionJson from "./fixtures/attention.json";
import coverageJson from "./fixtures/coverage.json";
import entryCandidatesJson from "./fixtures/entry_candidates.json";
import findRowIdsIpJson from "./fixtures/find_row_ids_ip.json";
import findRunIpJson from "./fixtures/find_run_ip.json";
import findRangedJson from "./fixtures/find_ranged.json";
import hostCardsJson from "./fixtures/host_cards.json";
import notebookListJson from "./fixtures/notebook_list.json";
import notebookImportAnswersJson from "./fixtures/notebook_import_answers.json";
import schemaDescribeJson from "./fixtures/schema_describe.json";
import sqlCheckOkJson from "./fixtures/sql_check_ok.json";
import sqlCheckRefusedJson from "./fixtures/sql_check_refused.json";
import sqlCheckAnswersJson from "./fixtures/sql_check_answers.json";
import sqlRunRefusalsJson from "./fixtures/sql_run_refusals.json";
import sqlCheckTooLongJson from "./fixtures/sql_check_too_long.json";
import sqlRunChannelsJson from "./fixtures/sql_run_channels.json";
import sqlRunTimesJson from "./fixtures/sql_run_times.json";
import stackChannelJson from "./fixtures/stack_channel.json";
import stackOpenChipsChannelJson from "./fixtures/stack_open_chips_channel.json";
import stackSqlChannelJson from "./fixtures/stack_sql_channel.json";
import stackGapsJson from "./fixtures/stack_gaps.json";
import stackAnswersJson from "./fixtures/stack_answers.json";
import stackManyJson from "./fixtures/stack_many.json";
import stackOpenChipsGapsJson from "./fixtures/stack_open_chips_gaps.json";
import caseSummaryJson from "./fixtures/case_summary.json";
import gridCountsEventsJson from "./fixtures/grid_counts_events.json";
import gridGroupsChannelJson from "./fixtures/grid_groups_channel.json";
import gridHistogramEventsJson from "./fixtures/grid_histogram_events.json";
import gridHistogramEventsNyJson from "./fixtures/grid_histogram_events_ny.json";
import gridPageEventsJson from "./fixtures/grid_page_events.json";
import gridPageEventsNyJson from "./fixtures/grid_page_events_ny.json";
import gridValuesChannelJson from "./fixtures/grid_values_channel.json";
import hostZonesJson from "./fixtures/host_zones.json";
import hostileRecordValuesJson from "./fixtures/hostile_record_values.json";
import reviewQueueJson from "./fixtures/review_queue.json";
import rowViewFirstJson from "./fixtures/row_view_first.json";
import sessionsJson from "./fixtures/sessions.json";
import viewsListJson from "./fixtures/views_list.json";
import overviewRelationsJson from "./fixtures/overview_relations.json";
import zoneToUtcJson from "./fixtures/zone_to_utc.json";

/**
 * `T` with string literals widened to `string`, number and boolean literals likewise, and tuples as arrays: what JSON
 * infers. A free JSON value (`JsonValue`: a proposal's `before` and `after`) is any JSON the engine wrote, taken as it
 * comes: the module's inference of objects of different keys (each key missing from one optional, as `undefined`)
 * fits no index signature.
 */
type Widen<T> = [JsonValue] extends [T]
  ? unknown
  : T extends string
  ? string
  : T extends number
    ? number
    : T extends boolean
      ? boolean
      : T extends null
        ? null
        : T extends readonly unknown[]
          ? Array<Widen<T[number]>>
          : T extends object
            ? { [K in keyof T]: Widen<T[K]> }
            : T;

/** A fresh deep copy of `json` as the generated type `G`; compiles only if every part of `json` fits `G`. */
function copy<G>(json: Widen<G>): G {
  return JSON.parse(JSON.stringify(json)) as G;
}

/** A relation of the recorded case, whole: its catalog entry, its columns and every row's cell texts. */
export interface RecordedRelation {
  info: RelationInfo;
  columns: ColumnMeta[];
  rows: Array<Array<string | null>>;
  /** The cells whose text did not convert, as [row, column] indices: the engine's own judgement. */
  failed: Array<[number, number]>;
  /** Per row, its summary as the engine's merged list gives it (`MergedRow.summary`). */
  summary: string[];
  /** Per row, its primary time as the engine's merged list has it, in UTC microseconds; null when the row has none. */
  time_us: Array<number | null>;
}

/** One text the engine checked (`sql_check`): the table the mock's check and its notebook's `params` answer from. */
export interface RecordedCheck {
  sql: string;
  check: SqlCheck;
}

/** The engine's check of a text over its cap (`SQL_TEXT_MAX`, as `max`), `chars` characters long: refused unscanned. */
export interface RecordedTooLong {
  max: number;
  chars: number;
  check: SqlCheck;
}

/**
 * One query the engine ran through the SQL tab's path (`sql_run`), by name: Review Focus 1's forms, each refused in
 * the engine's words, a placeholder value bound inert (its rows), and a relation the case does not have.
 */
export interface RecordedRun {
  name: string;
  sql: string;
  /** The placeholders' values it ran with, as name-value pairs. */
  params: Array<[string, string]>;
  result: SqlResult | null;
  error: { code: string; message: string } | null;
}

/** One wall-time conversion the engine made (`zone_to_utc`): its UTC text, or its refusal. */
export interface RecordedConversion {
  text: string;
  zone: string;
  end: boolean;
  utc: string | null;
  error: { code: string; message: string } | null;
}

/** One find the engine ran (`find_run`), with the rows it names (`find_row_ids`) and its merged list (`merged_page`). */
export interface RecordedFind {
  request: FindRequest;
  result: FindResult;
  row_ids: FindRowIds;
  merged: MergedListing<MergedView>;
}

/** One stack combination's `stack_open_chips`: the chips that select its rows, by the combination's key. */
export interface RecordedOpen {
  key: string;
  chips: Chip[];
}

/**
 * One stack the engine answered (`stack_answers`), with everything the Stack tab asks of the same request: the first
 * page (every combination), its SQL, each key's chips, and the `count_view` of the state it is over.
 */
export interface RecordedStack {
  state: GridState;
  by: string[];
  order: StackOrder;
  stack: Stack;
  sql: string;
  opens: RecordedOpen[];
  counts: GridCounts;
}

/** One page of a stack, as the engine answered it for this offset and limit. */
export interface RecordedPage {
  offset: number;
  limit: number;
  stack: Stack;
}

/**
 * One notebook file the engine imported (`notebook_import`), by its file's name: its report or its refusal, and the case
 * queries it added (Review Focus 5's hostile file, and the files refused by size, format, version and count).
 */
export interface RecordedImport {
  file: string;
  report: ImportReport | null;
  error: { code: string; message: string } | null;
  added: NotebookQuery[];
}

/** One page of an entry's candidates, as the engine answered it (`entry_candidates`) for this `limit` and `after`. */
export interface RecordedCandidatePage {
  limit: number;
  /** As the window sends it: the `kind`, `ioc_type`, `value` and `domain` of the page before's last candidate, as they came. */
  after: CandidateKey | null;
  page: Listing<Candidate>;
}

/**
 * One entry's candidates as the engine read them, by name: what its evidence rows hold in the columns candidates are
 * read from (each row's relation and its cells that are not null, as name-value pairs, in the evidence order), and each
 * page the recorder asked for. The recorded case has no record, so every `existing_id` is null.
 */
export interface RecordedCandidates {
  name: string;
  evidence: Array<{ relation: string; cells: Array<[string, string]> }>;
  pages: RecordedCandidatePage[];
}

/** A row of the recorded relations (`overview_relations`), as the mock names it: its relation and its place among its rows. */
export interface RecordedRowRef {
  relation: string;
  index: number;
}

/** A command's refusal, as the engine worded it. */
export interface RecordedError {
  code: string;
  message: string;
}

/**
 * One review item decided (`review_accept` or `review_reject`) in a case where every item of the queue, in order, was
 * decided the same way: the item as the decision answered it, its proposal and its batch's rows as they read after it
 * (null for another kind), and the engine's refusal of accepting and of rejecting it again.
 */
export interface RecordedDecision {
  item: ReviewRef;
  answer: ReviewItem;
  proposal: Proposal | null;
  batch_rows: RecordedRowRef[] | null;
  again: { accept: RecordedError; reject: RecordedError };
}

/**
 * One item accepted with the analyst's values (Accept and edit), in a case where every item of the queue, in order, was:
 * the engine's refusal (anything but an edit's proposal takes no values), or its decision as `RecordedDecision` holds
 * one.
 */
export interface RecordedEdited {
  item: ReviewRef;
  refusal: RecordedError | null;
  decision: RecordedDecision | null;
}

/**
 * The review queue of `oxl_fixtures::agent_case` (an agent's entry, IOC, mark batch and two proposals on the analyst's
 * entry) and every answer the Review tab asks of it: the queue whole and its counts, each proposal open, each batch's
 * rows (as rows of the recorded relations), each item accepted and rejected, each accepted with the analyst's `values`
 * (JSON text), and proposal 1 stale after the analyst retitled E-1 (the engine's refusal to accept it, and the item as
 * the queue then lists it, with its `stale_reason`).
 */
export interface RecordedReview {
  queue: Listing<ReviewItem>;
  counts: ReviewCounts;
  proposals: Proposal[];
  batches: Array<{ id: number; rows: RecordedRowRef[] }>;
  accepted: RecordedDecision[];
  rejected: RecordedDecision[];
  edited: { values: string; items: RecordedEdited[] };
  stale: { refusal: RecordedError; item: ReviewItem };
}

/** One loader per recorded file (by its name without `.json`). */
export const FIXTURES = {
  attention: () => copy<CheckRun[]>(attentionJson),
  coverage: () => copy<Coverage>(coverageJson),
  /**
   * The engine's pages of two entries' candidates, which the mock's `entry_candidates` replays: `mixed` (accounts and
   * IOCs of six types, some named twice in another spelling, beside values no record takes), in pages of 100, 5 and 7,
   * and `many` (120 accounts), in pages of 100.
   */
  entry_candidates: () => copy<RecordedCandidates[]>(entryCandidatesJson),
  find_row_ids_ip: () => copy<FindRowIds>(findRowIdsIpJson),
  find_run_ip: () => copy<FindResult>(findRunIpJson),
  /** The address found exactly over a recorded time range: the request, its answer, the rows it names and its merged list. */
  find_ranged: () => copy<RecordedFind>(findRangedJson),
  host_cards: () => copy<HostCards>(hostCardsJson),
  notebook_list: () => copy<NotebookQuery[]>(notebookListJson),
  /** The engine's imports of the notebook pane's files: the table the mock's `notebook_import` answers from. */
  notebook_import_answers: () => copy<RecordedImport[]>(notebookImportAnswersJson),
  schema_describe: () => copy<SchemaListing>(schemaDescribeJson),
  sql_check_ok: () => copy<SqlCheck>(sqlCheckOkJson),
  sql_check_refused: () => copy<SqlCheck>(sqlCheckRefusedJson),
  /** The engine's checks of the SQL tab's texts: the table the mock's `sql_check` answers from. */
  sql_check_answers: () => copy<RecordedCheck[]>(sqlCheckAnswersJson),
  /** The engine's answers to Review Focus 1's queries: the table the mock's `sql_run` answers those texts from. */
  sql_run_refusals: () => copy<RecordedRun[]>(sqlRunRefusalsJson),
  /** The engine's check of a text over `SQL_TEXT_MAX`: the mock's answer to any over-long text. */
  sql_check_too_long: () => copy<RecordedTooLong>(sqlCheckTooLongJson),
  sql_run_channels: () => copy<SqlResult>(sqlRunChannelsJson),
  /** A TIMESTAMP and the same instant as a TIMESTAMP WITH TIME ZONE, as the engine shows each (ruling R-F1). */
  sql_run_times: () => copy<SqlResult>(sqlRunTimesJson),
  stack_channel: () => copy<Stack>(stackChannelJson),
  stack_open_chips_channel: () => copy<Chip[]>(stackOpenChipsChannelJson),
  stack_sql_channel: () => copy<string>(stackSqlChannelJson),
  /** A loaded file's `Gap` column stacked: NULL, the empty string, the texts "(null)" and "(empty)", a quote, each marked apart. */
  stack_gaps: () => copy<Stack>(stackGapsJson),
  /** The stacks the mock answers by request: the events by Channel, and over a Channel chip by up to four columns. */
  stack_answers: () => copy<RecordedStack[]>(stackAnswersJson),
  /** A stack of 1,005 values, a page at a time. */
  stack_many: () => copy<RecordedPage[]>(stackManyJson),
  /** `stack_open_chips` of each combination of `stack_gaps`, by its key. */
  stack_open_chips_gaps: () => copy<RecordedOpen[]>(stackOpenChipsGapsJson),
  case_summary: () => copy<CaseSummary>(caseSummaryJson),
  grid_counts_events: () => copy<GridCounts>(gridCountsEventsJson),
  grid_groups_channel: () => copy<Listing<GroupView>>(gridGroupsChannelJson),
  grid_histogram_events: () => copy<Histogram>(gridHistogramEventsJson),
  grid_histogram_events_ny: () => copy<Histogram>(gridHistogramEventsNyJson),
  grid_page_events: () => copy<GridPage>(gridPageEventsJson),
  grid_page_events_ny: () => copy<GridPage>(gridPageEventsNyJson),
  grid_values_channel: () => copy<Listing<ValueCount>>(gridValuesChannelJson),
  host_zones: () => copy<HostZone[]>(hostZonesJson),
  /** Not an answer: the recorded case's relations whole, which the mock serves beside its own. */
  overview_relations: () => copy<RecordedRelation[]>(overviewRelationsJson),
  /** Not an answer: `oxl_fixtures::hostile_record_values()`, the values the mock's `HOSTILE_RECORD` must be. */
  hostile_record_values: () => copy<string[]>(hostileRecordValuesJson),
  /** The agent's case's review queue and the engine's answers to everything the Review tab asks of it. */
  review_queue: () => copy<RecordedReview>(reviewQueueJson),
  row_view_first: () => copy<RowView>(rowViewFirstJson),
  sessions: () => copy<Session[]>(sessionsJson),
  views_list: () => copy<ViewListing<SavedView>>(viewsListJson),
  /** The engine's answers to `zone_to_utc` for a few wall times: the table the mock answers from. */
  zone_to_utc: () => copy<RecordedConversion[]>(zoneToUtcJson),
} as const;

export const attention = FIXTURES.attention;
export const coverage = FIXTURES.coverage;
export const entryCandidates = FIXTURES.entry_candidates;
export const findRowIdsIp = FIXTURES.find_row_ids_ip;
export const findRunIp = FIXTURES.find_run_ip;
export const findRanged = FIXTURES.find_ranged;
export const hostCards = FIXTURES.host_cards;
export const notebookList = FIXTURES.notebook_list;
export const notebookImportAnswers = FIXTURES.notebook_import_answers;
export const schemaDescribe = FIXTURES.schema_describe;
export const sqlCheckOk = FIXTURES.sql_check_ok;
export const sqlCheckRefused = FIXTURES.sql_check_refused;
export const sqlCheckAnswers = FIXTURES.sql_check_answers;
export const sqlRunRefusals = FIXTURES.sql_run_refusals;
export const sqlCheckTooLong = FIXTURES.sql_check_too_long;
export const sqlRunChannels = FIXTURES.sql_run_channels;
export const sqlRunTimes = FIXTURES.sql_run_times;
export const stackChannel = FIXTURES.stack_channel;
export const stackOpenChipsChannel = FIXTURES.stack_open_chips_channel;
export const stackSqlChannel = FIXTURES.stack_sql_channel;
export const stackGaps = FIXTURES.stack_gaps;
export const stackAnswers = FIXTURES.stack_answers;
export const stackMany = FIXTURES.stack_many;
export const stackOpenChipsGaps = FIXTURES.stack_open_chips_gaps;
export const caseSummary = FIXTURES.case_summary;
export const gridCountsEvents = FIXTURES.grid_counts_events;
export const gridGroupsChannel = FIXTURES.grid_groups_channel;
export const gridHistogramEvents = FIXTURES.grid_histogram_events;
export const gridHistogramEventsNy = FIXTURES.grid_histogram_events_ny;
export const gridPageEvents = FIXTURES.grid_page_events;
export const gridPageEventsNy = FIXTURES.grid_page_events_ny;
export const gridValuesChannel = FIXTURES.grid_values_channel;
export const hostZones = FIXTURES.host_zones;
export const hostileRecordValues = FIXTURES.hostile_record_values;
export const reviewQueue = FIXTURES.review_queue;
export const rowViewFirst = FIXTURES.row_view_first;
export const sessions = FIXTURES.sessions;
export const viewsList = FIXTURES.views_list;
export const zoneToUtc = FIXTURES.zone_to_utc;
