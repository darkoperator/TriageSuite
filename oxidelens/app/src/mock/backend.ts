// DEV AND TEST ONLY: a fake backend so the UI can be worked on in a plain browser (`npm run dev:mock`) and tested
// without the desktop app. `api.ts` loads it by a dynamic import behind `__OXL_MOCK__`, so a production build holds
// none of it; tests reach it through `test/backend.ts`.
//
// It answers exactly the commands `api.ts` calls (the typed table below is checked against the generated contract by
// the compiler and against `api.ts` by `backend.test.ts`), with the contract's shapes, from the seeded data in
// `generated.ts` and the recorded answers in `test/fixtures`. It keeps the engine's behaviour where a screen depends
// on it: no case open answers `no_case`, a newer query on a slot supersedes the older one, `query_cancel` interrupts
// by id, a second write while one runs answers `busy`, and a write emits `case-changed` (a load also a job). The case
// record (entries, evidence, records, links, tags, notes, history) is `records.ts`'s, seeded with an agent's entry, an
// undated one and the engine fixtures' hostile record values; a record write names what it touched as the app does.
//
// The Overview, Find, Stack, SQL and notebook commands answer from the recorded fixtures (`record_fixtures`), whose
// relations are the engine fixtures' (`evtxtriage_events`...), not the mock's own. `find_run` streams `find-progress`
// per relation of the recorded find, `setMockFindDelay` apart, and stops after the relation it is on when its query is
// cancelled or superseded, answering what it found with `cancelled: true`, as the app does; each event says how many
// relations are searched of the recorded `total`. A find over a time range answers the engine's recorded find of that
// very range (`find_ranged.json`: its answer, the rows it names, its merged list), and any other range is refused,
// saying so: the mock works out no range (ruling R-12d). A stack is looked up by what it asks (the relation, the enabled chips'
// filters, search, hosts, columns and order) among the engine's recorded stacks (`stack_answers.json`), and a stack the
// recorder did not ask is refused, saying so. Times come as recorded, shown in UTC whatever zone is asked. The notebook keeps the
// recorded case queries (an analyst's and an agent's) and changes them in memory; an import replays the engine's recorded
// import of a file of the same name (`notebook_import_answers.json`). An entry's candidates are the engine's recorded
// pages of one recorded entry (`entry_candidates.json`: `mixed` unless `setMockCandidates` names another), looked up by
// the `limit` and `after` asked, whatever the mock's entry holds; a page the recorder did not ask is refused, saying so.
// The review queue is the engine's recording of an agent's case (`review_queue.json`), replayed by `review.ts`: its
// items, proposals and decisions are that case's, and its batch's rows are rows of the recorded relations.
// The recorded relations' rows carry
// what the engine's merged list says of each (`overview_relations.json`: its summary, and its primary time in
// microseconds), which the mock repeats in its merged lists, the detail pane and the case record, and does not work out.
//
// What it does NOT do: it holds no rules. Filters, sorts and groups are only as faithful as a screen needs; times are
// always shown in UTC whatever zone is asked (the answer says `UTC`); a regex is JavaScript's. Do not test engine
// behaviour here: that is `cargo test`'s.
import type { AppEvent, CommandArgs, CommandResult, EventPayload } from "../contract/generated/commands";
import type { CaseSummary } from "../contract/generated/CaseSummary";
import type { Cell } from "../contract/generated/Cell";
import type { Chip } from "../contract/generated/Chip";
import type { ColourRule } from "../contract/generated/ColourRule";
import type { ColumnMeta } from "../contract/generated/ColumnMeta";
import type { FoundBinary } from "../contract/generated/FoundBinary";
import type { SqlType } from "../contract/generated/SqlType";
import type { TimeSemantics } from "../contract/generated/TimeSemantics";
import type { FilterNode } from "../contract/generated/FilterNode";
import type { FindRequest } from "../contract/generated/FindRequest";
import type { FindResult } from "../contract/generated/FindResult";
import type { GridCell } from "../contract/generated/GridCell";
import type { GridState } from "../contract/generated/GridState";
import type { StackOrder } from "../contract/generated/StackOrder";
import type { GroupView } from "../contract/generated/GroupView";
import type { Leaf } from "../contract/generated/Leaf";
import type { MarkCounts } from "../contract/generated/MarkCounts";
import type { MarkState } from "../contract/generated/MarkState";
import type { MergedView } from "../contract/generated/MergedView";
import type { NotebookQuery } from "../contract/generated/NotebookQuery";
import type { QueueView } from "../contract/generated/QueueView";
import type { ConfigReport } from "../contract/generated/ConfigReport";
import type { RelationInfo } from "../contract/generated/RelationInfo";
import type { RelationMarks } from "../contract/generated/RelationMarks";
import type { RemovalPreview } from "../contract/generated/RemovalPreview";
import type { RemoveReport } from "../contract/generated/RemoveReport";
import type { SavedView } from "../contract/generated/SavedView";
import type { Settings } from "../contract/generated/Settings";
import type { SourceInfo } from "../contract/generated/SourceInfo";
import type { SourceRecord } from "../contract/generated/SourceRecord";
import type { ValueCount } from "../contract/generated/ValueCount";
import type { ValuePart } from "../contract/generated/ValuePart";
import type { ViewDoc } from "../contract/generated/ViewDoc";
import type { ViewWarning } from "../contract/generated/ViewWarning";
import { EVENT_RELATION, MAX_HIGHLIGHTS } from "../contract/generated/limits";
import { isTrace } from "../records/TraceMarks";
import { leftOutNote } from "../find/notes";
import * as fx from "../test/fixtures";
import { EVENT_COLUMNS, EVENT_ROWS, HAYABUSA_COLUMNS, HAYABUSA_FIRST_ID, HAYABUSA_ROWS, eventRows, hayabusaRows } from "./generated";
import * as rec from "./records";
import * as rev from "./review";
import { MockQueue } from "./processing";

type CmdCode = "not_found" | "invalid" | "refused" | "no_case" | "busy" | "superseded" | "interrupted" | "internal";
const fail = (code: CmdCode, message: string): never => {
  throw { code, message };
};

// ------------------------------------------------------------------------------------------------------------ state

/** How long a mock answer takes; tests set 0 (see `test/backend.ts`), `npm run dev:mock` keeps a little. */
let latencyMs = 25;
export function setMockLatency(ms: number): void {
  latencyMs = ms;
}
const nap = () => new Promise<void>((resolve) => setTimeout(resolve, latencyMs));

/** How long `find_run` takes per relation before it sends that relation's `find-progress`; tests set it to cancel mid-stream. */
const FIND_DELAY_MS = 150;
let findDelayMs = FIND_DELAY_MS;
export function setMockFindDelay(ms: number): void {
  findDelayMs = ms;
}

const NOW = "2026-01-10T12:00:00.000000Z";
const MOCK_CASE_ID = "0123456789abcdef0123456789abcdef";

interface MockRelation {
  info: RelationInfo;
  columns: ColumnMeta[];
  rows: ReadonlyArray<ReadonlyArray<string | null>>;
  firstId: number;
  /** The cells whose text did not convert, by row index: a recorded relation's, as the engine flagged them. */
  failed?: ReadonlyMap<number, ReadonlySet<number>>;
  /**
   * A recorded relation's rows as the engine's merged list gives them, by row index: each one's summary, and its time
   * in UTC microseconds (null: none) on `primaryTime`, the primary time the relation was recorded with.
   */
  engine?: { primaryTime: string | null; summary: readonly string[]; timeUs: ReadonlyArray<number | null> };
}

/** The relations as the case's catalog writes left them (`column_declare`, `primary_time_set`), less a removed source's. */
function relations(): MockRelation[] {
  const edits = current?.catalog;
  const removed = current?.removedSources ?? new Set<number>();
  return baseRelations().filter((r) => !removed.has(sourceOf(r.info.name))).map((r) => {
    const e = edits?.get(r.info.name);
    if (!e) return r;
    return {
      ...r,
      info: e.primaryTime === undefined ? r.info : { ...r.info, primary_time: e.primaryTime },
      columns: r.columns.map((c) => (Object.hasOwn(e.columns, c.name) ? { ...c, ...e.columns[c.name] } : c)),
    };
  });
}

/**
 * The source that feeds each relation. The recorded summary lists two runs: in the mock, the first feeds the recorded
 * relations and the second the generated ones (the engine would have the second supersede the first; the mock keeps
 * them apart so that removing either leaves the other's datasets).
 */
const sourceOf = (relation: string): number => (generatedRelations().some((r) => r.info.name === relation) ? 2 : 1);

/** The relations source `id` feeds, sorted, removed or not. */
const datasetsOf = (id: number): string[] => baseRelations().map((r) => r.info.name).filter((n) => sourceOf(n) === id).sort();

/**
 * The annotations on the rows of source `id`'s relations, as the engine's `removal_preview` counts them: marks, tags,
 * notes not deleted, and evidence.
 */
function annotationsOf(id: number): RemoveReport {
  const c = theCase();
  const ranges = baseRelations().filter((r) => sourceOf(r.info.name) === id).map((r) => [r.firstId, r.firstId + r.rows.length] as const);
  const on = (row: number) => ranges.some(([from, to]) => row >= from && row < to);
  let tags = 0;
  for (const [row, t] of c.records.tags) if (on(row)) tags += t.size;
  return {
    orphaned_marks: [...c.marks.keys()].filter(on).length,
    orphaned_tags: tags,
    orphaned_notes: c.records.notes.filter((n) => on(n.row_id)).length,
    orphaned_evidence: [...c.records.evidence.values()].flat().filter((e) => on(e.row_id)).length,
    warnings: [],
  };
}

/** Source `id` of the recorded summary, live: `not_found` for an unknown id, `refused` for one already removed. */
function liveSource(id: number): SourceInfo {
  const source = fx.caseSummary().sources.find((s) => s.id === id) ?? fail("not_found", `not found: no source ${id}`);
  if (theCase().removedSources.has(id)) fail("refused", `refused: source ${id} was already removed`);
  return source;
}

function removalPreview(id: number): RemovalPreview {
  const s = liveSource(id);
  // The mock's two runs feed separate datasets, so neither supersedes the other: both are in view.
  return { source_id: id, kind: s.kind, path: s.path, run_id: s.run_id, datasets: datasetsOf(id), in_view: true, annotations: annotationsOf(id) };
}

/** `remove_source` as the analyst: refused while annotations would be orphaned and the removal is not confirmed. */
function removeSource(id: number, confirmOrphans: boolean): RemoveReport {
  liveSource(id);
  const report = annotationsOf(id);
  const total = report.orphaned_marks + report.orphaned_tags + report.orphaned_notes + report.orphaned_evidence;
  if (total > 0 && !confirmOrphans) {
    fail("refused", `refused: source ${id} has annotations on its rows: ${total}; removing it may orphan them. Confirm to remove it anyway`);
  }
  theCase().removedSources.add(id);
  return report;
}

/** Where the recorded relations' row ids start, past every generated row. */
const RECORDED_FIRST_ID = 900_000;
/** How many ids each recorded relation is given (each has far fewer rows). */
const RECORDED_ID_SPAN = 10_000;

/**
 * The recorded case's relations, whole (`overview_relations.json`): the recorded Overview names them, so its finding
 * links and coverage counts open tabs the mock fills from the same case.
 */
const recordedFrom = (relations: fx.RecordedRelation[]): MockRelation[] =>
  relations.map((r, i) => {
    const failed = new Map<number, Set<number>>();
    for (const [row, col] of r.failed) failed.set(row, (failed.get(row) ?? new Set()).add(col));
    const engine = { primaryTime: r.info.primary_time, summary: r.summary, timeUs: r.time_us };
    return { info: r.info, columns: r.columns, rows: r.rows, firstId: RECORDED_FIRST_ID + i * RECORDED_ID_SPAN, failed, engine };
  });
let recorded = recordedFrom(fx.FIXTURES.overview_relations());

/**
 * Serve `relations` as the recorded ones until `resetMock` (tests only): a test gives a row a recorded value its cells
 * do not say, to show which of the two the mock answers from.
 */
export function setMockRecorded(relations: fx.RecordedRelation[]): void {
  recorded = recordedFrom(relations);
}

/** The recorded entry (`entry_candidates.json`, by name) whose candidates every entry of the mock answers with. */
const CANDIDATES = "mixed";
let candidatesOf = CANDIDATES;

/** Install a TriageSuite on the mock's machine until `resetMock` (tests only). */
export function setMockFoundBinary(found: FoundBinary): void {
  foundBinary = found;
}

/** Answer `entry_candidates` with the recorded entry named `name` until `resetMock` (tests only). */
export function setMockCandidates(name: string): void {
  candidatesOf = name;
}

/** Whether cell `col` of row `index` failed to convert (only a recorded relation says; generated cells all convert). */
const failedAt = (rel: MockRelation, index: number, col: number): boolean => rel.failed?.get(index)?.has(col) ?? false;

function baseRelations(): MockRelation[] {
  return [...generatedRelations(), ...recorded];
}

function generatedRelations(): MockRelation[] {
  return [
    {
      info: {
        name: "mock_events", kind: "dataset", tool: "EvtxTriage", rows: EVENT_ROWS, hosts: ["SRV01", "WS01"],
        primary_time: "TimeCreated", evidence_path_column: "SourceFile", host_column: "_triage_host",
      },
      columns: EVENT_COLUMNS, rows: eventRows(), firstId: 1,
    },
    {
      info: {
        name: "mock_hayabusa", kind: "dataset", tool: "Hayabusa", rows: HAYABUSA_ROWS, hosts: ["WS01"],
        primary_time: "Timestamp", evidence_path_column: null, host_column: "_triage_host",
      },
      columns: HAYABUSA_COLUMNS, rows: hayabusaRows(), firstId: HAYABUSA_FIRST_ID,
    },
  ];
}

const relationNamed = (name: string): MockRelation =>
  relations().find((r) => r.info.name === name) ?? fail("not_found", `no relation named ${name}`);

interface MockCase {
  path: string;
  name: string;
  displayZone: string;
  views: SavedView[];
  nextViewId: number;
  marks: Map<number, MarkState>;
  records: rec.MockRecords;
  /** The review queue: the recorded agent's case's, replayed (`review.ts`). */
  review: rev.MockReview;
  /** The case's own notebook queries, by position (the starter set is the recorded one, read-only). */
  notebook: NotebookQuery[];
  nextNotebookId: number;
  /** Catalog writes by relation: a primary time chosen, and columns declared. */
  catalog: Map<string, { primaryTime?: string | null; columns: Record<string, Pick<ColumnMeta, "sql_type" | "time_semantics" | "origin">> }>;
  /** The sources removed (`source_remove`): their relations leave every view, and the summary lists them removed. */
  removedSources: Set<number>;
}

function defaultSettings(): Settings {
  return {
    version: 1, theme: "dark", font_size: 12, left_pane: "open", right_pane: "open", histogram: true,
    analyst: "analyst01", recent: ["/cases/acme.case.duckdb"], layouts: {}, colour_rules: {},
    processing: { binary: null, config: null, profile: null, output_by_case: {} },
  };
}

let settings = defaultSettings();
/** The TriageSuite installed on the mock's machine: none, unless a test says so. */
let foundBinary: FoundBinary | null = null;
/** The files the mock's processing commands see on disk: the example TOML, and every one *Create from example* wrote. */
const MOCK_FILES = ["/mock/triage.toml"];
const mockFiles = new Set(MOCK_FILES);
let current: MockCase | null = null;
let generation = 0;
let writing = false;
/** The query each slot is waiting for an answer to, and the ids `query_cancel` named. */
const slotQuery = new Map<string, string>();
const cancelled = new Set<string>();
const listeners = new Map<AppEvent, Set<(payload: never) => void>>();
/** The processing queue's announcements (`processing-changed`): `seq` rises with each. */
let processingSeq = 0;
/** How often the processing queue steps by itself under `npm run dev:mock`; tests step it by hand (`null`). */
const PROCESSING_STEP_MS = 700;
const newQueue = (stepMs: number | null) =>
  new MockQueue(() => mockEmit("processing-changed", { seq: ++processingSeq }), fail, stepMs);
let processing = newQueue(PROCESSING_STEP_MS);
/** The versions of Hayabusa and Takajo that `tools_install` installs, and those installed. */
const TOOL_RELEASES = { hayabusa: "3.4.0", takajo: "2.9.0" } as const;
let installedTools = new Map<string, string>();
const toolBin = (tool: string) => {
  const version = installedTools.get(tool);
  return version === undefined
    ? { bin: null, bin_source: null, rules_newest_utc: null }
    : {
        bin: `/mock/tools/${tool}/${version}/${tool}`, bin_source: "managed" as const,
        rules_newest_utc: tool === "hayabusa" ? "2026-12-20T08:00:00.0000000Z" : null,
      };
};

/** Back to a fresh app with no case open: tests call it before each test. */
export function resetMock(): void {
  settings = defaultSettings();
  foundBinary = null;
  mockFiles.clear();
  for (const f of MOCK_FILES) mockFiles.add(f);
  current = null;
  generation = 0;
  writing = false;
  slotQuery.clear();
  cancelled.clear();
  listeners.clear();
  processing.dispose();
  processing = newQueue(null);
  installedTools = new Map();
  processingSeq = 0;
  latencyMs = 25;
  findDelayMs = FIND_DELAY_MS;
  recorded = recordedFrom(fx.FIXTURES.overview_relations());
  candidatesOf = CANDIDATES;
}

/** Replace the open case's marks outright, whatever its evidence gives them (tests only). */
export function setMockMarks(marks: ReadonlyArray<readonly [number, MarkState]>): void {
  theCase().marks = new Map(marks);
}

// ----------------------------------------------------------------------------------------------------------- events

/** Moves the processing queue `n` steps (tests: the queue moves only when told). */
export function advanceMockProcessing(n = 1): void {
  for (let i = 0; i < n; i++) processing.advance();
}

/** Appends `text` to item `id`'s run log without a queue event, as a running suite writing its log does (tests). */
export function appendMockProcessingLog(id: number, text: string): void {
  processing.appendLog(id, text);
}

/** How often the processing queue steps by itself (`null`: only when `advanceMockProcessing` is called). */
export function setMockProcessingStep(ms: number | null): void {
  processing.setStep(ms);
}

/** The mock's event bus: `api.ts`'s `onCaseChanged` and `onJob` listen here under `__OXL_MOCK__`. */
export function mockOn<E extends AppEvent>(event: E, handler: (payload: EventPayload[E]) => void): () => void {
  const set = listeners.get(event) ?? new Set();
  set.add(handler as (payload: never) => void);
  listeners.set(event, set);
  return () => set.delete(handler as (payload: never) => void);
}

/** Sends `payload` to every listener of `event`. */
export function mockEmit<E extends AppEvent>(event: E, payload: EventPayload[E]): void {
  for (const handler of [...(listeners.get(event) ?? [])]) handler(payload as never);
}

// --------------------------------------------------------------------------------------------------- read and write

/** Characters in a query id and in a slot name, as the app checks them (`MAX_ID`, `MAX_SLOT` in `queries.rs`). */
const MAX_ID = 64;
const MAX_SLOT = 1024;
const NAME_CHARS = /^[A-Za-z0-9_\-:.]+$/;

/** The app's `check_name` and `check_slot`: a name the window should never send is `invalid`. */
function checkName(what: string, value: string, max: number): void {
  if (value.length > max || !NAME_CHARS.test(value)) fail("invalid", `a ${what} is 1 to ${max} characters of A-Z a-z 0-9 _ - : .`);
}

/** A read: needs a case, registers on its slot, takes its time, and ends `superseded` or `interrupted` if told to. */
async function read<T>(slot: string, queryId: string, work: () => T): Promise<T> {
  if (!current) fail("no_case", "no case is open");
  checkName("slot", slot, MAX_SLOT);
  checkName("query id", queryId, MAX_ID);
  slotQuery.set(slot, queryId);
  await nap();
  if (cancelled.delete(queryId)) fail("interrupted", "the query was cancelled");
  if (slotQuery.get(slot) !== queryId) fail("superseded", "a newer query took this slot");
  slotQuery.delete(slot);
  if (!current) fail("no_case", "no case is open");
  return work();
}

/** A write: needs a case (`no_case`), one at a time (`busy`), then `case-changed` with `kinds`. A job announces itself first and finishes before the change. */
async function write<T>(kinds: string[], work: () => T, job?: { kind: string; label: string }): Promise<T> {
  if (!current) fail("no_case", "no case is open");
  if (writing) fail("busy", "another change is running");
  writing = true;
  try {
    if (job) mockEmit("job-started", job);
    let result: T;
    try {
      await nap();
      result = work();
    } catch (e) {
      if (job) mockEmit("job-finished", { kind: job.kind, ok: false, message: (e as { message?: string }).message ?? null });
      throw e;
    }
    generation += 1;
    // The app's order: job-started, the write, job-finished, then case-changed.
    if (job) mockEmit("job-finished", { kind: job.kind, ok: true, message: null });
    mockEmit("case-changed", { kinds, generation });
    return result;
  } finally {
    writing = false;
  }
}

function theCase(): MockCase {
  return current ?? fail("no_case", "no case is open");
}

function openMock(path: string, name: string): CaseSummary {
  const base = path.split(/[\\/]/).pop() ?? path;
  // Opening closes the case before: as `case_close`, nothing registered on it keeps its slot.
  slotQuery.clear();
  processing.dispose();
  const suspicious = [5, 41, 902];
  current = {
    path, name: name || base.replace(/\.duckdb$/, "").replace(/\.case$/, ""), displayZone: "UTC",
    views: fx.viewsList().items.map((v) => ({ ...v, pattern: "mock_*" })), nextViewId: 100,
    marks: new Map<number, MarkState>(suspicious.map((id) => [id, "suspicious"])),
    records: rec.seedRecords(mockRows, analyst(), suspicious),
    review: rev.seedReview(),
    notebook: fx.notebookList().filter((q) => q.set === "case"),
    nextNotebookId: 100,
    catalog: new Map(),
    removedSources: new Set(),
  };
  syncMarks([...current.records.evidence.values()].flat().map((e) => e.row_id));
  generation += 1;
  settings = { ...settings, recent: [path, ...settings.recent.filter((p) => p !== path)].slice(0, 10) };
  return summary();
}

/** An open or a create: one at a time, and (as in the app) no `case-changed`: the window re-reads on its own answer. */
async function open(path: string, name: string): Promise<CaseSummary> {
  if (writing) fail("busy", "another change is running");
  writing = true;
  try {
    await nap();
    return openMock(path, name);
  } finally {
    writing = false;
  }
}

function summary(): CaseSummary {
  const c = theCase();
  const template = fx.caseSummary();
  return {
    // The recorded summary's format: the engine's own (format 7), which the recorded review data needs (format 5 or later).
    path: c.path, name: c.name, case_id: MOCK_CASE_ID, format: template.format, display_zone: c.displayZone,
    hosts: ["SRV01", "WS01"], relations: relations().map((r) => r.info),
    sources: template.sources.map((src) => ({ ...src, removed: c.removedSources.has(src.id) })),
    mark_counts: markCounts(),
  };
}

/** The marks of the rows the mock holds, in all and per relation, as the engine's `mark_counts` counts them. */
function markCounts(): MarkCounts {
  const marks = theCase().marks;
  const by_relation: RelationMarks[] = [];
  for (const rel of [...relations()].sort((x, y) => (x.info.name < y.info.name ? -1 : x.info.name > y.info.name ? 1 : 0))) {
    const counts: RelationMarks = { relation: rel.info.name, suspicious: 0, malicious: 0, malicious_flagged: 0, agent_malicious: 0 };
    for (let i = 0; i < rel.rows.length; i++) {
      const mark = marks.get(rowIdOf(rel, i));
      if (mark) counts[mark] += 1;
    }
    if (counts.suspicious + counts.malicious + counts.malicious_flagged + counts.agent_malicious > 0) by_relation.push(counts);
  }
  const total = (k: MarkState) => by_relation.reduce((n, r) => n + r[k], 0);
  return {
    suspicious: total("suspicious"), malicious: total("malicious"), malicious_flagged: total("malicious_flagged"),
    agent_malicious: total("agent_malicious"), by_relation,
  };
}

// --------------------------------------------------------------------------------------------- filters, sorts, rows

type Row = ReadonlyArray<string | null>;

const isUtc = (col: ColumnMeta) => col.time_semantics === "utc";
/** The text a filter compares and a screen shows: a utc time as `YYYY-MM-DD HH:MM:SS.fffffff`. */
const shown = (col: ColumnMeta, v: string | null) => (v !== null && isUtc(col) ? v.replace("T", " ").replace(/Z$/, "") : v);
const numeric = (col: ColumnMeta) => col.sql_type === "BIGINT" || col.sql_type === "UBIGINT";

function leaves(node: FilterNode, out: Leaf[] = []): Leaf[] {
  if ("and" in node) node.and.forEach((n) => leaves(n, out));
  else if ("or" in node) node.or.forEach((n) => leaves(n, out));
  else if ("not" in node) leaves(node.not, out);
  else out.push(node);
  return out;
}

function compare(a: string, b: string, numbers: boolean): number {
  if (numbers) return Number(a) - Number(b);
  return a < b ? -1 : a > b ? 1 : 0;
}

/** `_mark`: `eq`, `ne` or `in` over the marks (`suspicious`, `malicious`, `malicious_flagged`, `agent_malicious`) and `none`, as the engine's filter compiler takes it. */
function markMatches(leaf: Leaf, mark: string | null): boolean {
  const is = (v: unknown) =>
    v === "none" ? mark === null
    : v === "suspicious" || v === "malicious" || v === "malicious_flagged" || v === "agent_malicious" ? mark === v
    : fail("invalid", `_mark is "suspicious", "malicious", "malicious_flagged", "agent_malicious" or "none"`);
  switch (leaf.op) {
    case "eq": return is(leaf.value);
    case "ne": return !is(leaf.value);
    case "in": return Array.isArray(leaf.value) && leaf.value.some(is);
    default: return fail("invalid", "_mark takes eq, ne or in");
  }
}

function leafMatches(leaf: Leaf, rel: MockRelation, row: Row, mark: string | null, index: number): boolean {
  if (leaf.column === "_mark") return markMatches(leaf, mark);
  const i = rel.columns.findIndex((c) => c.name === leaf.column);
  if (i < 0) fail("invalid", `the relation has no column ${leaf.column}`);
  const col = rel.columns[i];
  const raw = shown(col, row[i]);
  const fold = (s: string) => (leaf.case_sensitive ? s : s.toLowerCase());
  const text = raw ?? "";
  const want = leaf.value === null ? "" : Array.isArray(leaf.value) ? "" : String(leaf.value);
  const list = Array.isArray(leaf.value) ? leaf.value.map(String) : [want];
  switch (leaf.op) {
    case "eq": return raw !== null && fold(text) === fold(want);
    case "ne": return raw === null || fold(text) !== fold(want);
    case "contains": return fold(text).includes(fold(want));
    case "not_contains": return !fold(text).includes(fold(want));
    case "starts_with": return fold(text).startsWith(fold(want));
    case "ends_with": return fold(text).endsWith(fold(want));
    case "regex":
      try {
        return new RegExp(want, leaf.case_sensitive ? "" : "i").test(text);
      } catch {
        return fail("invalid", `not a regular expression: ${want}`);
      }
    case "in": return raw !== null && list.some((v) => fold(v) === fold(text));
    case "not_in": return raw === null || !list.some((v) => fold(v) === fold(text));
    case "between": return raw !== null && compare(text, list[0] ?? "", numeric(col)) >= 0 && compare(text, list[1] ?? "", numeric(col)) <= 0;
    case "gt": return raw !== null && compare(text, want, numeric(col)) > 0;
    case "gte": return raw !== null && compare(text, want, numeric(col)) >= 0;
    case "lt": return raw !== null && compare(text, want, numeric(col)) < 0;
    case "lte": return raw !== null && compare(text, want, numeric(col)) <= 0;
    case "is_empty": return raw === null || raw === "";
    case "not_empty": return raw !== null && raw !== "";
    case "conversion_failed": return failedAt(rel, index, i);
  }
}

function nodeMatches(node: FilterNode, rel: MockRelation, row: Row, mark: string | null, index: number): boolean {
  if ("and" in node) return node.and.every((n) => nodeMatches(n, rel, row, mark, index));
  if ("or" in node) return node.or.some((n) => nodeMatches(n, rel, row, mark, index));
  if ("not" in node) return !nodeMatches(node.not, rel, row, mark, index);
  return leafMatches(node, rel, row, mark, index);
}

function searchMatcher(state: GridState): ((row: Row) => boolean) | null {
  const { text, regex, case_sensitive } = state.search;
  if (text === "") return null;
  let re: RegExp | null = null;
  if (regex) {
    try {
      re = new RegExp(text, case_sensitive ? "" : "i");
    } catch {
      return fail("invalid", `not a regular expression: ${text}`);
    }
  }
  const needle = case_sensitive ? text : text.toLowerCase();
  return (row) => row.some((v) => v !== null && (re ? re.test(v) : (case_sensitive ? v : v.toLowerCase()).includes(needle)));
}

interface Selection {
  rel: MockRelation;
  /** Indices into `rel.rows`, filtered and sorted. */
  rows: number[];
  hits: (row: Row) => boolean;
}

/** The rows `state` shows. `skipChips` leaves out chips by id (the values popover counts without its own column's). */
function select(state: GridState, skipChips: readonly string[] = []): Selection {
  // The engine refuses the whole state, for every read, past its cap.
  if (state.highlight.length > MAX_HIGHLIGHTS) fail("invalid", `a grid highlights at most ${MAX_HIGHLIGHTS} values, not ${state.highlight.length}`);
  const rel = relationNamed(state.relation);
  const search = searchMatcher(state);
  const hostIx = rel.columns.findIndex((c) => c.role === "host");
  const chips = state.chips.filter((c) => c.enabled && !skipChips.includes(c.id));
  const hits = search ?? (() => false);
  const marks = theCase().marks;
  let rows: number[] = [];
  for (let i = 0; i < rel.rows.length; i++) {
    const row = rel.rows[i];
    if (state.hosts.length && !state.hosts.includes(row[hostIx] ?? "")) continue;
    const mark = marks.get(rowIdOf(rel, i)) ?? null;
    if (!chips.every((c) => nodeMatches(c.filter, rel, row, mark, i))) continue;
    if (search && state.search.mode === "filter" && !search(row)) continue;
    rows.push(i);
  }
  const keys = state.sort.length
    ? state.sort
    : rel.info.primary_time ? [{ column: rel.info.primary_time, descending: false }] : [];
  for (const key of [...keys].reverse()) {
    const c = rel.columns.findIndex((col) => col.name === key.column);
    if (c < 0) fail("invalid", `the relation has no column ${key.column}`);
    const sign = key.descending ? -1 : 1;
    rows = rows.sort((a, b) => {
      const x = shown(rel.columns[c], rel.rows[a][c]);
      const y = shown(rel.columns[c], rel.rows[b][c]);
      if (x === y) return 0;
      if (x === null) return 1;
      if (y === null) return -1;
      return sign * compare(x, y, numeric(rel.columns[c]));
    });
  }
  return { rel, rows, hits };
}

/** `text` with A-Z lowered and nothing else: the engine ignores ASCII case only, so `É` and `é` stay apart. */
const asciiLower = (text: string) => text.replace(/[A-Z]/g, (c) => c.toLowerCase());

/** The cell a page carries: the text cut to the engine's 2,000 characters, a utc time also as display text. A cell is
 *  flagged as an IOC when its whole text equals a live IOC's value (the engine's rule is exact, case ignored; a clipped cell is never flagged),
 *  and `hl` when its whole text, not only the part sent, contains a highlight term, ASCII case ignored. */
function gridCell(col: ColumnMeta, v: string | null, iocs: ReadonlySet<string>, highlight: readonly string[], failed = false): GridCell {
  const clipped = v !== null && v.length > 2000;
  const text = clipped ? v.slice(0, 2000) : v;
  const hl = v !== null && highlight.some((term) => asciiLower(v).includes(asciiLower(term)));
  return { text, display: isUtc(col) && text !== null && !failed ? shown(col, text) : null, failed, clipped, ioc: v !== null && !clipped && iocs.has(v.toLowerCase()), hl };
}

const rowIdOf = (rel: MockRelation, index: number) => rel.firstId + index;

function findRow(rowId: number): { rel: MockRelation; row: Row; index: number } {
  for (const rel of relations()) {
    const index = rowId - rel.firstId;
    if (index >= 0 && index < rel.rows.length) return { rel, row: rel.rows[index], index };
  }
  return fail("not_found", `no row ${rowId}`);
}

/** The days of each month of a common year. */
const MONTH_DAYS = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/**
 * UTC text as the engine takes it (`YYYY-MM-DDTHH:MM:SS[.f]Z`, one to seven fractional digits, every field in range:
 * `parse_utc_text` in the engine's time.rs) as microseconds since 1970, the seventh digit dropped; null for any other
 * text. The arithmetic is `records.ts`'s `epochMicros`.
 */
export function utcMicros(text: string): number | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,7})?Z$/.exec(text);
  if (m === null) return null;
  const [year, month, day, hour, minute, second] = m.slice(1).map(Number);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = month === 2 && leap ? 29 : (MONTH_DAYS[month - 1] ?? 0);
  if (year === 0 || day === 0 || day > days || hour > 23 || minute > 59 || second > 59) return null;
  return rec.epochMicros(text);
}

/**
 * Row `index`'s primary time, as written and in UTC microseconds, or null when it has none. A recorded relation's is
 * the engine's (`engine.timeUs`), so a cell that did not convert is no time, as in the engine's lists; the mock works
 * one out only for a generated relation, and for a recorded one whose primary time was changed here
 * (`primary_time_set`): the cell's text when it is UTC text.
 */
function timeOf(rel: MockRelation, index: number): { text: string; us: number } | null {
  const text = rel.rows[index][rel.columns.findIndex((c) => c.name === rel.info.primary_time)] ?? null;
  if (text === null) return null;
  const us = rel.engine && rel.engine.primaryTime === rel.info.primary_time ? rel.engine.timeUs[index] : utcMicros(text);
  return us === null ? null : { text, us };
}

/** A generated relation's summary is cut to this, as the engine cuts one (query/around.rs `SUMMARY_CAP`). */
const SUMMARY_CAP = 300;

/**
 * Row `index`'s one-line summary. A recorded relation's is the engine's own, as recorded (`engine.summary`); a
 * generated relation's is its `Message` or `Details` cell, cut to 300 characters.
 */
function summaryOf(rel: MockRelation, index: number): string {
  if (rel.engine) return rel.engine.summary[index];
  const text = rel.rows[index][rel.columns.findIndex((c) => c.name === "Message" || c.name === "Details")] ?? "";
  return text.length <= SUMMARY_CAP ? text : [...text].slice(0, SUMMARY_CAP).join("");
}

/** The record's view of the mock's rows (`records.ts`): relation, host, primary time as an entry's, summary, cells. */
function factsOf(rel: MockRelation, index: number): rec.RowFacts {
  const row = rel.rows[index];
  const time = timeOf(rel, index);
  return {
    relation: rel.info.name,
    derived: isTrace(rel.info.name, rel.info.kind),
    host: row[rel.columns.findIndex((c) => c.role === "host")] ?? null,
    // The engine writes an entry's time with six fractional digits; the mock's rows have seven.
    time: time === null ? null : time.text.replace(/(\.\d{6})\d(Z)$/, "$1$2"),
    summary: summaryOf(rel, index),
    cells: rel.columns.map((c, i) => [c.name, row[i]] as const),
  };
}

const mockRows: rec.Rows = {
  facts(rowId) {
    for (const rel of relations()) {
      const index = rowId - rel.firstId;
      if (index >= 0 && index < rel.rows.length) return factsOf(rel, index);
    }
    return null;
  },
  *all() {
    for (const rel of relations()) for (let i = 0; i < rel.rows.length; i++) yield [rowIdOf(rel, i), factsOf(rel, i)];
  },
};

/** Each of `rows` takes the mark its evidence and S give it (`records.ts`'s `derivedMark`). */
function syncMarks(rows: Iterable<number>): void {
  const c = theCase();
  for (const id of rows) {
    const mark = rec.derivedMark(c.records, id);
    if (mark) c.marks.set(id, mark);
    else c.marks.delete(id);
  }
}

const clip = (text: string | null): [string | null, boolean] =>
  text !== null && text.length > 2000 ? [text.slice(0, 2000), true] : [text, false];

// ---------------------------------------------------------------------------------------------------- colour rules

function colourRulesFor(relation: string): ColourRule[] {
  if (relation === "mock_hayabusa") {
    // The engine's shape: ids `hayabusa-<level>`, names `Hayabusa level: <word>`, crit red, high orange, med amber, low green.
    const rule = (level: string, word: string, colour: ColourRule["colour"]): ColourRule => ({
      id: `hayabusa-${level}`, name: `Hayabusa level: ${word}`, enabled: true, colour, scope: "row",
      filter: { column: "Level", op: "eq", value: level, case_sensitive: false },
    });
    return [rule("crit", "critical", "red"), rule("high", "high", "orange"), rule("med", "medium", "amber"), rule("low", "low", "green")];
  }
  return [];
}

// ------------------------------------------------------------------------------------------------------- the table

function splitValue(text: string | null): ValuePart[] {
  if (text === null) return [{ key: null, value: "" }];
  if (text.includes("¦")) {
    const parts = text.split("¦").map((p) => p.trim());
    if (parts.length >= 2) {
      return parts.map((p) => {
        const at = p.indexOf(": ");
        return at < 0 ? { key: null, value: p } : { key: p.slice(0, at), value: p.slice(at + 2) };
      });
    }
  }
  return [{ key: null, value: text }];
}

const viewColumnsMissing = (doc: ViewDoc, names: Set<string>): ViewWarning[] => {
  const warnings: ViewWarning[] = [];
  for (const chip of doc.chips) {
    for (const leaf of leaves(chip.filter)) {
      if (!names.has(leaf.column)) {
        warnings.push({ part: "chip", name: leaf.column, message: `chip "${chip.label}" names the missing column ${leaf.column}` });
      }
    }
  }
  for (const key of doc.sort) {
    if (!names.has(key.column)) warnings.push({ part: "sort", name: key.column, message: `sort names the missing column ${key.column}` });
  }
  for (const column of doc.group_by) {
    if (!names.has(column)) warnings.push({ part: "group", name: column, message: `grouping names the missing column ${column}` });
  }
  for (const rule of doc.colour_rules) {
    for (const leaf of leaves(rule.filter)) {
      if (!names.has(leaf.column)) {
        warnings.push({ part: "colour_rule", name: leaf.column, message: `colour rule "${rule.name}" names the missing column ${leaf.column}` });
      }
    }
  }
  return warnings;
};

const globMatches = (pattern: string, name: string) =>
  new RegExp("^" + pattern.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*") + "$").test(name);

const analyst = () => `analyst:${settings.analyst ?? "analyst01"}`;

// What each record write touches, as the app's `case-changed` names it (`cmd/record.rs`).
const MARKS = ["marks"];
const ENTRY = ["entries"];
const REVIEW = ["entries", "marks"];
const EVIDENCE = ["entries", "marks", "records"];
const RECORD = ["records", "entries"];
const LINK = ["entries", "records"];

// What deciding a review item touches (`cmd/review.rs`).
const DECIDE = ["entries", "marks", "records", "review"];

/** The mock's id of a row of the recorded relations, by its relation and its place among that relation's rows. */
const recordedRowId = (row: fx.RecordedRowRef): number => {
  const rel = relations().find((r) => r.info.name === row.relation && r.engine !== undefined);
  return rel ? rowIdOf(rel, row.index) : fail("not_found", `${row.relation} is not a recorded relation`);
};

// What every notebook write touches (`cmd/notebook.rs`).
const NOTEBOOK = ["notebook"];

/**
 * What a stack request is about, for looking up the engine's recorded answer: the relation, the enabled chips' filters,
 * the search, the hosts and the columns (chip ids and labels, the sort and the shown columns do not change a stack).
 */
const stackRequestKey = (state: GridState, by: string[]): string =>
  canonical({
    relation: state.relation, filters: state.chips.filter((c) => c.enabled).map((c) => c.filter), search: state.search,
    hosts: state.hosts, by,
  });
/** JSON with every object's keys in order, so two equal requests read the same whatever order their fields came in. */
function canonical(value: unknown): string {
  const sorted = (v: unknown): unknown =>
    Array.isArray(v)
      ? v.map(sorted)
      : v !== null && typeof v === "object"
        ? Object.fromEntries(Object.entries(v).sort(([x], [y]) => (x < y ? -1 : x > y ? 1 : 0)).map(([k, x]) => [k, sorted(x)]))
        : v;
  return JSON.stringify(sorted(value));
}
/** The recorded stacks of `by` over `state`, in any order. */
const recordedStacks = (state: GridState, by: string[]) =>
  fx.FIXTURES.stack_answers().filter((r) => stackRequestKey(r.state, r.by) === stackRequestKey(state, by));
/** The engine's recorded stack of `by` over `state` in `order`; refused, naming it, when the recorder did not ask it. */
function recordedStack(state: GridState, by: string[], order: StackOrder): fx.RecordedStack {
  return (
    recordedStacks(state, by).find((r) => r.order === order) ??
    fail("invalid", `the mock has no recorded stack of ${state.relation} by ${by.join(", ")} (${order}) over this filter`)
  );
}

/** A file export that is a read and a job (the SQL and stack exports), as `grid_export` is answered. */
async function exportJob(a: { slot: string; queryId: string; path: string }, rows: () => number) {
  // As the app's: no job without a case; otherwise `job-started` before the read and `job-finished` after it, failed or not.
  if (!current) fail("no_case", "no case is open");
  mockEmit("job-started", { kind: "export", label: a.path.split(/[\\/]/).pop() ?? a.path });
  try {
    const n = await read(a.slot, a.queryId, rows);
    mockEmit("job-finished", { kind: "export", ok: true, message: null });
    return { rows: n, path: a.path };
  } catch (e) {
    mockEmit("job-finished", { kind: "export", ok: false, message: (e as { message?: string }).message ?? null });
    throw e;
  }
}

/**
 * The engine's recorded answer to a find over a time range (`find_ranged.json`, ruling R-12d): the mock works out no
 * range itself. Null for a find with no range, which the recorded unbounded find answers (`find_run_ip.json`); a range
 * the recorder did not run is refused, saying so, rather than answered with another find's numbers.
 */
function recordedFindOf(request: FindRequest): fx.RecordedFind | null {
  if (request.from === null && request.to === null) return null;
  const r = fx.findRanged();
  const same =
    r.request.value === request.value && r.request.mode === request.mode && r.request.from === request.from && r.request.to === request.to &&
    r.request.hosts.length === request.hosts.length && r.request.hosts.every((h, i) => request.hosts[i] === h);
  return same ? r : fail("invalid", `the mock has no recorded find of ${JSON.stringify(request.value)} from ${request.from ?? "any time"} to ${request.to ?? "any time"}`);
}

/** The recorded find, streamed: after each relation's delay its `find-progress`, then, unless the query was cancelled
 *  or superseded meanwhile, the next. Stopped, it answers what it searched with `cancelled: true`, as the app does; the
 *  mock does not work out `hosts_not_seen` for a cut find and answers none. */
async function findRun(a: CommandArgs["find_run"]): Promise<FindResult> {
  // The case the find runs on: once another is open (or none), it says nothing more about it.
  const onCase = current ?? fail("no_case", "no case is open");
  const whole = recordedFindOf(a.request)?.result ?? fx.findRunIp();
  slotQuery.set(a.slot, a.queryId);
  const searched: string[] = [];
  let stopped = false;
  try {
    for (const relation of whole.searched) {
      await new Promise<void>((resolve) => setTimeout(resolve, findDelayMs));
      if (current !== onCase) fail("no_case", "the case the find ran on is closed");
      searched.push(relation);
      mockEmit("find-progress", {
        queryId: a.queryId, relation, hits: whole.hits.filter((h) => h.relation === relation),
        common: whole.common.find((c) => c.relation === relation) ?? null, searched: searched.length,
        total: whole.total,
      });
      if (cancelled.has(a.queryId) || slotQuery.get(a.slot) !== a.queryId) {
        stopped = true;
        break;
      }
    }
  } finally {
    cancelled.delete(a.queryId);
    if (slotQuery.get(a.slot) === a.queryId) slotQuery.delete(a.slot);
  }
  if (!stopped) return whole;
  return {
    hits: whole.hits.filter((h) => searched.includes(h.relation)), common: whole.common.filter((c) => searched.includes(c.relation)), searched,
    no_hit: whole.no_hit.filter((r) => searched.includes(r)), hosts_not_seen: [], total: whole.total, cancelled: true,
  };
}

/**
 * Whether `text` holds more than `max` code points (an astral character is one, and so is a lone surrogate). It reads
 * at most `max + 1` of them and builds nothing, so a text of any length costs no more than one just over `max`. A text
 * within `max` UTF-16 units is within it in code points too, and is not read at all.
 */
export function moreCodePointsThan(text: string, max: number): boolean {
  if (text.length <= max) return false;
  const points = text[Symbol.iterator]();
  let count = 0;
  while (points.next().done !== true) {
    count += 1;
    if (count > max) return true;
  }
  return false;
}

/**
 * Whether `sql` is over the engine's cap (`SQL_TEXT_MAX`, as recorded beside its refusal in `sql_check_too_long.json`),
 * in characters as the engine counts them. Such a text is refused unscanned: it names no placeholder.
 */
const tooLong = (sql: string): boolean => moreCodePointsThan(sql, fx.sqlCheckTooLong().max);

/**
 * The engine's check of `sql`: its recorded refusal of an over-long text (the length checked first, before any scan),
 * else its check of that very text when the recorder checked it (`sql_check_answers.json`); undefined otherwise.
 */
const recordedCheck = (sql: string) =>
  tooLong(sql) ? fx.sqlCheckTooLong().check : fx.sqlCheckAnswers().find((c) => c.sql === sql)?.check;

/**
 * MOCK ONLY, APPROXIMATE, NOT THE ENGINE'S RULE (ruling R-15b): every `[name]` with `name` matching
 * `[a-z][a-z0-9_]{0,31}`, each once, in the order first seen. Unlike the engine's `params_of` it does not skip
 * comments or quoted identifiers. Used only for a text the recorder did not check, so `dev:mock` still shows boxes for
 * SQL typed freely or a notebook query added or edited there.
 */
const approximateParams = (sql: string): string[] => [...new Set([...sql.matchAll(/\[([a-z][a-z0-9_]{0,31})\]/g)].map((m) => m[1]))];

/**
 * The placeholders a query's text names: the engine's own answer when the recorder checked that text, else the mock's
 * approximation.
 */
const recordedParams = (sql: string): string[] => recordedCheck(sql)?.params ?? approximateParams(sql);

/** The engine's answer to `sql` run with `params` when the recorder ran exactly that (`sql_run_refusals.json`). */
function recordedRun(sql: string, params: Record<string, string>) {
  const same = (a: Record<string, string>, b: Record<string, string>) =>
    Object.keys(a).length === Object.keys(b).length && Object.entries(a).every(([k, v]) => b[k] === v);
  return fx.sqlRunRefusals().find((r) => r.sql === sql && same(Object.fromEntries(r.params), params));
}

function notebookQuery(id: number): NotebookQuery {
  return theCase().notebook.find((q) => q.id === id) ?? fail("not_found", `no notebook query ${id}`);
}

/** A record export: a read on its slot announced as a job, as the app's. */
async function recordExport(a: { slot: string; queryId: string; path: string }) {
  if (!current) fail("no_case", "no case is open");
  mockEmit("job-started", { kind: "export", label: a.path.split(/[\\/]/).pop() ?? a.path });
  try {
    const rows = await read(a.slot, a.queryId, () => rec.exportRows(theCase().records));
    mockEmit("job-finished", { kind: "export", ok: true, message: null });
    return { rows, path: a.path };
  } catch (e) {
    mockEmit("job-finished", { kind: "export", ok: false, message: (e as { message?: string }).message ?? null });
    throw e;
  }
}

/** The engine's `declare_type` refusals for a type and zone on one column, worded as it words them. */
function checkDeclaration(relation: string, column: string, sqlType: SqlType, semantics: TimeSemantics | null): void {
  const col = relationNamed(relation).columns.find((c) => c.name === column) ?? fail("not_found", `${relation} has no column ${column}`);
  if (sqlType === "TIMESTAMP" && semantics === null) fail("invalid", "a timestamp needs its time semantics: utc or unknown");
  if (sqlType === "TIMESTAMP" && semantics === "local") fail("invalid", "local time semantics are not supported yet: declare utc or unknown");
  if (sqlType !== "TIMESTAMP" && semantics !== null) fail("invalid", `time semantics apply only to a timestamp, not to ${sqlType}`);
  if (col.origin === "suite") fail("invalid", `${relation}.${column} is already typed by the suite; its type cannot be redeclared`);
}

function declareInMock(relation: string, column: string, sqlType: SqlType, semantics: TimeSemantics | null): void {
  const c = theCase();
  const e = c.catalog.get(relation) ?? { columns: {} };
  e.columns[column] = { sql_type: sqlType, time_semantics: semantics, origin: "analyst" };
  c.catalog.set(relation, e);
}

type Handlers = { [C in keyof CommandArgs]: (a: CommandArgs[C]) => Promise<CommandResult[C]> | CommandResult[C] };

const handlers: Handlers = {
  // case
  case_new: (a) => open(a.path, a.name),
  case_open: (a) => open(a.path, ""),
  case_close: () => {
    if (writing) fail("busy", "another change is running");
    current = null;
    generation += 1;
    slotQuery.clear();
    // The queue belongs to the case: its items are discarded and its run cancelled.
    processing.dispose();
    processing.notify();
    return null;
  },
  case_summary: (a) => read(a.slot, a.queryId, summary),

  // loading: the mock has no files; a load adds nothing but still runs as a job and announces a change
  load_run: (a) =>
    write(["sources"], () => ({ source_id: 3, relations: [], superseded: [], warnings: [], skipped: [] }), {
      kind: "load_run", label: a.path.split(/[\\/]/).pop() ?? a.path,
    }),
  load_file: (a) =>
    write(["sources"], () => ({ source_id: 3, relations: [], superseded: [], warnings: [], skipped: [] }), {
      kind: "load_file", label: a.path.split(/[\\/]/).pop() ?? a.path,
    }),
  load_trace: (a) => {
    const name = a.path.split(/[\\/]/).pop() ?? a.path;
    const report = { source_id: 3, relations: [], superseded: [], warnings: [], skipped: [] };
    return write(["sources"], () => ({ loaded: [{ trace: name, folder: name, report }], already: [], failed: [] }), {
      kind: "load_trace", label: name,
    });
  },
  source_removal_preview: (a) => read(a.slot, a.queryId, () => removalPreview(a.id)),
  source_remove: (a) => write(["sources"], () => removeSource(a.id, a.confirmOrphans), { kind: "source_remove", label: `source ${a.id}` }),

  // what the case holds
  columns: (a) => read(a.slot, a.queryId, () => relationNamed(a.relation).columns),
  sessions: (a) => read(a.slot, a.queryId, () => fx.sessions()),
  host_zones: (a) => read(a.slot, a.queryId, () => fx.hostZones()),
  zone_names: () => ["America/New_York", "Asia/Tokyo", "Etc/UTC", "Europe/London", "UTC"],
  ioc_guess: (a) => rec.guessIocType(a.value),
  tactics: () => [...rec.TACTICS],
  display_zone_set: (a) =>
    write(["display_zone"], () => {
      theCase().displayZone = a.zone;
      return null;
    }),
  // The engine's `declare_type` and `set_primary_time` refusals, worded as it words them.
  column_declare: (a) => {
    const semantics = a.semantics ?? null;
    checkDeclaration(a.relation, a.column, a.sqlType, semantics);
    return write(["catalog"], () => {
      declareInMock(a.relation, a.column, a.sqlType, semantics);
      return null;
    });
  },
  // With a type, the declaration and the primary time are one write: every refusal comes before anything changes.
  primary_time_set: (a) => {
    const rel = relationNamed(a.relation);
    const column = a.column ?? null;
    const sqlType = a.sqlType ?? null;
    const semantics = a.semantics ?? null;
    if (sqlType === null && semantics !== null) fail("invalid", "a zone is declared with a type: give the column's type too");
    if (sqlType !== null && column === null) fail("invalid", "a type is declared for a column: name the column to make the primary time");
    if (sqlType !== null && column !== null) checkDeclaration(a.relation, column, sqlType, semantics);
    if (column !== null) {
      const col = rel.columns.find((c) => c.name === column) ?? fail("not_found", `${a.relation} has no column ${column}`);
      if ((sqlType ?? col.sql_type) !== "TIMESTAMP") fail("invalid", `${a.relation}.${column} is not a timestamp; declare its type first`);
    }
    return write(["catalog"], () => {
      if (sqlType !== null && column !== null) declareInMock(a.relation, column, sqlType, semantics);
      const c = theCase();
      const e = c.catalog.get(a.relation) ?? { columns: {} };
      e.primaryTime = column;
      c.catalog.set(a.relation, e);
      return null;
    });
  },

  // the grid
  grid_page: (a) =>
    read(a.slot, a.queryId, () => {
      const sel = select(a.state);
      const names = a.state.columns ?? sel.rel.columns.map((c) => c.name);
      const cols = names.map((n) => sel.rel.columns.findIndex((c) => c.name === n)).filter((i) => i >= 0);
      const picked = sel.rows.slice(a.offset, a.offset + a.limit);
      const rules = a.options.rules;
      const ruleErrors: Array<[number, string]> = [];
      const usable = rules.map((r, i) => {
        const missing = leaves(r.filter).find((l) => l.column !== "_mark" && !sel.rel.columns.some((c) => c.name === l.column));
        if (missing && r.enabled) ruleErrors.push([i, `the relation has no column ${missing.column}`]);
        return r.enabled && !missing;
      });
      const marks = theCase().marks;
      const iocs = new Set(theCase().records.iocs.filter((x) => !x.deleted).map((x) => x.value.toLowerCase()));
      return {
        columns: cols.map((i) => sel.rel.columns[i]),
        row_ids: picked.map((i) => rowIdOf(sel.rel, i)),
        marks: picked.map((i) => marks.get(rowIdOf(sel.rel, i)) ?? null),
        cells: picked.map((i) => cols.map((c) => gridCell(sel.rel.columns[c], sel.rel.rows[i][c], iocs, a.state.highlight, failedAt(sel.rel, i, c)))),
        row_rule: picked.map((i) => {
          const at = rules.findIndex((r, n) => usable[n] && nodeMatches(r.filter, sel.rel, sel.rel.rows[i], marks.get(rowIdOf(sel.rel, i)) ?? null, i));
          return at < 0 ? null : at;
        }),
        rule_columns: rules.map((r) => [...new Set(leaves(r.filter).map((l) => l.column).filter((n) => n !== "_mark"))]),
        rule_errors: ruleErrors,
        search_hits: picked.map((i) => a.state.search.mode === "find" && sel.hits(sel.rel.rows[i])),
        truncated: a.offset + a.limit < sel.rows.length,
        zone: "UTC",
      };
    }),
  grid_counts: (a) =>
    read(a.slot, a.queryId, () => ({ rows: select(a.state).rows.length, total: relationNamed(a.state.relation).rows.length, failed_values: 0 })),
  grid_groups: (a) =>
    read(a.slot, a.queryId, () => {
      const sel = select(a.state);
      const level = a.parent.length;
      const idx = a.by.map((n) => sel.rel.columns.findIndex((c) => c.name === n));
      if (level >= a.by.length || idx.some((i) => i < 0)) fail("invalid", "grouping names a column the relation lacks");
      const timeIx = sel.rel.columns.findIndex((c) => c.name === sel.rel.info.primary_time);
      const marks = theCase().marks;
      const groups = new Map<string | null, GroupView>();
      for (const r of sel.rows) {
        const row = sel.rel.rows[r];
        if (a.parent.some((p, k) => row[idx[k]] !== p)) continue;
        const key = row[idx[level]];
        const g = groups.get(key) ?? { key, key_clipped: false, full_key: null, count: 0, first: null, last: null, suspicious: 0 };
        const [cut, clipped] = clip(key);
        g.key = cut;
        g.key_clipped = clipped;
        g.full_key = clipped ? key : null;
        g.count += 1;
        const t = timeIx >= 0 ? shown(sel.rel.columns[timeIx], row[timeIx]) : null;
        if (t !== null) {
          if (g.first === null || t < g.first) g.first = t;
          if (g.last === null || t > g.last) g.last = t;
        }
        if (marks.has(rowIdOf(sel.rel, r))) g.suspicious += 1;
        groups.set(key, g);
      }
      const all = [...groups.values()].sort((x, y) => y.count - x.count || String(x.key).localeCompare(String(y.key)));
      return { items: all.slice(a.offset, a.offset + a.limit), truncated: a.offset + a.limit < all.length };
    }),
  grid_histogram: (a) =>
    read(a.slot, a.queryId, () => {
      const sel = select(a.state);
      const name = a.column ?? sel.rel.info.primary_time;
      const ci = sel.rel.columns.findIndex((c) => c.name === name);
      if (ci < 0) fail("invalid", "the relation has no time column to bucket");
      const col = sel.rel.columns[ci];
      // Hour buckets (`YYYY-MM-DD HH`), merged into wider ones of whole hours when there are more than `maxBuckets`.
      const perHour = new Map<string, { count: number; suspicious: number }>();
      let untimed = 0;
      const marks = theCase().marks;
      for (const r of sel.rows) {
        const t = shown(col, sel.rel.rows[r][ci]);
        if (t === null) {
          untimed += 1;
          continue;
        }
        const b = perHour.get(t.slice(0, 13)) ?? { count: 0, suspicious: 0 };
        b.count += 1;
        if (marks.has(rowIdOf(sel.rel, r))) b.suspicious += 1;
        perHour.set(t.slice(0, 13), b);
      }
      const hours = [...perHour.entries()].sort(([x], [y]) => (x < y ? -1 : 1));
      const width = Math.max(1, Math.ceil(hours.length / Math.max(1, a.maxBuckets)));
      const buckets = [];
      for (let i = 0; i < hours.length; i += width) {
        const chunk = hours.slice(i, i + width);
        const first = chunk[0][0];
        const last = chunk[chunk.length - 1][0];
        buckets.push({
          start: `${first.replace(" ", "T")}:00:00.000000Z`, label: `${first}:00:00`, end_label: `${last}:59:59`, index: buckets.length,
          count: chunk.reduce((n, [, v]) => n + v.count, 0), suspicious: chunk.reduce((n, [, v]) => n + v.suspicious, 0),
        });
      }
      return { column: col.name, time_semantics: col.time_semantics, zone: "UTC", bucket_seconds: 3600 * width, buckets, slots: buckets.length, untimed };
    }),
  grid_values: (a) =>
    read(a.slot, a.queryId, () => {
      const sel = select(a.state, a.exceptChips);
      const ci = sel.rel.columns.findIndex((c) => c.name === a.column);
      if (ci < 0) fail("invalid", `the relation has no column ${a.column}`);
      const counts = new Map<string | null, number>();
      for (const r of sel.rows) {
        const v = shown(sel.rel.columns[ci], sel.rel.rows[r][ci]);
        if (a.contains && !(v ?? "").toLowerCase().includes(a.contains.toLowerCase())) continue;
        counts.set(v, (counts.get(v) ?? 0) + 1);
      }
      const all: ValueCount[] = [...counts].map(([value, count]) => {
        const [text, clipped] = clip(value);
        return { value: text, clipped, count };
      });
      all.sort((x, y) =>
        a.order === "commonest" ? y.count - x.count : a.order === "rarest" ? x.count - y.count : String(x.value).localeCompare(String(y.value)),
      );
      return { items: all.slice(a.offset, a.offset + a.limit), truncated: a.offset + a.limit < all.length };
    }),
  grid_empty_columns: (a) =>
    read(a.slot, a.queryId, () => {
      const sel = select(a.state);
      return sel.rel.columns.filter((_, c) => sel.rows.every((r) => (sel.rel.rows[r][c] ?? "") === "")).map((c) => c.name);
    }),
  grid_matches: (a) =>
    read(a.slot, a.queryId, () => {
      const sel = select(a.state);
      const all = a.state.search.mode === "find"
        ? sel.rows
            .map((r, offset) => ({ offset, r }))
            .filter(({ r }) => sel.hits(sel.rel.rows[r]))
            .map((m, i) => ({ ...m, ordinal: i + 1 }))
        : [];
      const none = a.from === null || a.from === undefined;
      const later = a.backward
        ? all.filter(({ offset }) => none || offset < a.from!).reverse()
        : all.filter(({ offset }) => none || offset > a.from!);
      return {
        items: later.slice(0, a.limit).map(({ offset, r, ordinal }) => ({ offset, row_id: rowIdOf(sel.rel, r), ordinal })),
        truncated: later.length > a.limit,
      };
    }),
  grid_match_count: (a) =>
    read(a.slot, a.queryId, () => {
      const sel = select(a.state);
      return a.state.search.mode === "find" ? sel.rows.filter((r) => sel.hits(sel.rel.rows[r])).length : 0;
    }),
  grid_row_offset: (a) =>
    read(a.slot, a.queryId, () => {
      const sel = select(a.state);
      const index = a.rowId - sel.rel.firstId;
      const at = sel.rows.indexOf(index);
      return index >= 0 && index < sel.rel.rows.length && at >= 0 ? at : null;
    }),
  grid_row_ids: (a) =>
    read(a.slot, a.queryId, () => {
      // As the engine: ranges merged where they overlap, counted before anything is read, refused past 10,000.
      const merged: Array<[number, number]> = [];
      for (const [from, to] of [...a.ranges].sort((x, y) => x[0] - y[0])) {
        if (to < from) fail("invalid", `a selected range ends before it starts (${from} to ${to})`);
        const last = merged[merged.length - 1];
        if (last && from <= last[1] + 1) last[1] = Math.max(last[1], to);
        else merged.push([from, to]);
      }
      const asked = merged.reduce((n, [from, to]) => n + (to - from + 1), 0);
      if (asked > 10_000) fail("invalid", `select at most 10,000 rows (you have ${asked.toLocaleString("en-US")})`);
      const sel = select(a.state);
      return merged.flatMap(([from, to]) => sel.rows.slice(from, to + 1).map((r) => rowIdOf(sel.rel, r)));
    }),
  grid_row_positions: (a) =>
    read(a.slot, a.queryId, () => {
      const sel = select(a.state);
      const at = new Map(sel.rows.map((r, i) => [rowIdOf(sel.rel, r), i]));
      return a.ids.map((id): [number, number | null] => [id, at.get(id) ?? null]);
    }),
  grid_export: async (a) => {
    const rows = await read(a.slot, a.queryId, () => select(a.state).rows.length);
    mockEmit("job-started", { kind: "export", label: a.path.split(/[\\/]/).pop() ?? a.path });
    mockEmit("job-finished", { kind: "export", ok: true, message: null });
    return { rows, path: a.path };
  },
  date_range_chip: (a) =>
    read(a.slot, a.queryId, (): Chip => {
      const rel = relationNamed(a.relation);
      const col = rel.columns.find((c) => c.name === a.column);
      if (!col || col.sql_type !== "TIMESTAMP") fail("invalid", `${a.column} is not a time column`);
      const stamp = /^\d{4}-\d\d-\d\d( \d\d:\d\d:\d\d)?$/;
      for (const v of [a.from, a.to]) if (v && !stamp.test(v)) fail("invalid", `not a date and time: ${v}`);
      if (!a.from && !a.to) fail("invalid", "a date range needs a start or an end");
      const filter: Leaf = a.from && a.to
        ? { column: a.column, op: "between", value: [a.from, a.to], case_sensitive: false }
        : { column: a.column, op: a.from ? "gte" : "lte", value: (a.from ?? a.to)!, case_sensitive: false };
      return { id: `range-${a.column}`, label: `${a.column}: ${a.from ?? "…"} to ${a.to ?? "…"}`, enabled: true, origin: "date_range", filter };
    }),
  // The engine's recorded conversions (`zone_to_utc.json`), looked up as asked: the mock converts no time itself.
  zone_to_utc: (a) =>
    read(a.slot, a.queryId, () => {
      const hit =
        fx.zoneToUtc().find((c) => c.text === a.text && c.zone === a.zone && c.end === a.end) ??
        fail("invalid", `the mock has no recorded conversion of ${JSON.stringify(a.text)} on ${a.zone}`);
      if (hit.error !== null) fail(hit.error.code as CmdCode, hit.error.message);
      return hit.utc!;
    }),
  default_colour_rules: (a) => read(a.slot, a.queryId, () => colourRulesFor(a.relation)),

  // one row
  row_view: (a) =>
    read(a.slot, a.queryId, () => {
      const { rel, row, index } = findRow(a.rowId);
      const hostIx = rel.columns.findIndex((c) => c.role === "host");
      const fileIx = rel.columns.findIndex((c) => c.name === rel.info.evidence_path_column);
      const outIx = rel.columns.findIndex((c) => c.role === "output_file");
      const cells: Array<[string, Cell]> = rel.columns.map((c, i) => [c.name, { text: row[i], failed: false, clipped: false }]);
      return {
        detail: {
          row_id: a.rowId, standing: "active", current_row: null, relation: rel.info.name, source_id: 1, host: row[hostIx],
          hash: a.rowId.toString(16).padStart(64, "0"), active: true, fields: cells, mark: theCase().marks.get(a.rowId) ?? null,
          marked_by: theCase().marks.has(a.rowId) ? rec.derivedMarkedBy(theCase().records, a.rowId) ?? "analyst:analyst01" : null,
          stored_mark: theCase().records.stored.get(a.rowId)?.kind ?? null,
          stored_by: theCase().records.stored.get(a.rowId)?.by ?? null,
          tags: rec.rowTags(theCase().records, a.rowId), notes: rec.notesList(theCase().records, a.rowId, 1000, 0).items,
          evidence_path: fileIx >= 0 ? row[fileIx] : null, output_file: row[outIx],
        },
        fields: rel.columns.map((meta, i) => ({ meta, text: row[i], display: isUtc(meta) && row[i] !== null ? `${shown(meta, row[i])} Z` : null, failed: false })),
        provenance: {
          host: row[hostIx], source_id: 1, derived: isTrace(rel.info.name, rel.info.kind), run_id: row[0], evidence_path: fileIx >= 0 ? row[fileIx] : null,
          locator: ["row", String(a.rowId - rel.firstId + 2)], output_file: row[outIx], output_file_listed: true,
        },
        summary: summaryOf(rel, index) || null,
        anchor: (() => {
          const time = timeOf(rel, index);
          return time && row[hostIx] ? { host: row[hostIx]!, at: time.text } : null;
        })(),
        zone: "UTC",
      };
    }),
  cell_value: (a) =>
    read(a.slot, a.queryId, () => {
      const { rel, row } = findRow(a.rowId);
      const i = rel.columns.findIndex((c) => c.name === a.column);
      if (i < 0) fail("invalid", `the relation has no column ${a.column}`);
      return { text: row[i], parts: splitValue(row[i]) };
    }),
  around_totals: (a) =>
    read(a.slot, a.queryId, () => {
      const { rel } = findRow(a.rowId);
      // About one event every 17 seconds on this data; the real count is the engine's.
      return a.windows.map((seconds) => ({ seconds, rows: Math.min(rel.rows.length, 1 + 2 * Math.ceil(seconds / 17)) }));
    }),
  // Only a row of a trace cites records. The mock names the first recorded event, one of a replaced run, and a log.
  source_records: (a) =>
    read(a.slot, a.queryId, () => {
      const { rel, row } = findRow(a.rowId);
      if (!isTrace(rel.info.name, rel.info.kind)) fail("invalid", `row ${a.rowId} is not from a trace, so it cites no records`);
      const host = row[rel.columns.findIndex((c) => c.role === "host")] ?? "";
      const events = relations().find((r) => r.info.name === EVENT_RELATION);
      const whole = { host, file: "Security.evtx", channel: "Security", event_id: null, record_id: null, time: null };
      const items: SourceRecord[] = [
        {
          ...whole, event_id: 4624, record_id: 11, time: "2026-01-05T02:40:00.0000000Z",
          found: events ? { kind: "row", row_id: events.firstId, time_checked: true } : { kind: "host_not_in_case" },
        },
        ...(events
          ? [{ ...whole, event_id: 4634, record_id: 12, time: "2026-01-05T02:41:00.0000000Z", found: { kind: "superseded" as const, row_ids: [events.firstId], total: 1, time_checked: true } }]
          : []),
        { ...whole, found: { kind: "log_only" } },
      ];
      return { items: items.slice(a.offset, a.offset + a.limit), truncated: a.offset + a.limit < items.length };
    }),
  merged_page: (a) =>
    read(a.slot, a.queryId, () => {
      const marks = theCase().marks;
      // A batch's rows: the ones the engine recorded it still marks.
      const batchIds = new Set("batch" in a.source ? rev.batchRowIds(theCase().review, a.source.batch.id, recordedRowId, fail) : []);
      // A find over a time range: the engine's recorded merged list of it, paged; the mock filters no range itself.
      const ranged = "find" in a.source ? recordedFindOf(a.source.find) : null;
      if (ranged !== null) {
        const items = ranged.merged.items.map((v) => ({ ...v, row: { ...v.row, mark: marks.get(v.row.row_id) ?? v.row.mark } }));
        return {
          items: items.slice(a.offset, a.offset + a.limit),
          truncated: items.length > a.offset + a.limit || ranged.merged.truncated,
          left_out: ranged.merged.left_out,
        };
      }
      const out: Array<{ view: MergedView; us: number | null }> = [];
      for (const rel of relations()) {
        const timeCol = rel.columns.find((c) => c.name === rel.info.primary_time) ?? null;
        // A row with no time is never within a window around one; an unbounded find or a mark lists it with a null time,
        // last. (A find over a time range is the engine's recorded list, above.)
        const timed = "around" in a.source;
        if (timeCol === null && timed) continue;
        const hostIx = rel.columns.findIndex((c) => c.role === "host");
        for (let i = 0; i < rel.rows.length; i++) {
          const row = rel.rows[i];
          const id = rowIdOf(rel, i);
          if ("find" in a.source) {
            const find = a.source.find;
            const needle = find.value.toLowerCase();
            const hit = row.some((v) => v !== null && (find.mode === "exact" ? v.toLowerCase() === needle : v.toLowerCase().includes(needle)));
            if (!hit || (find.hosts.length && !find.hosts.includes(row[hostIx] ?? ""))) continue;
          } else if ("around" in a.source) {
            if (row[hostIx] !== a.source.around.host) continue;
          } else if ("marked" in a.source) {
            const mark = marks.get(id);
            if (!mark || !a.source.marked.marks.includes(mark)) continue;
          } else if ("entry" in a.source) {
            const held = theCase().records.evidence.get(a.source.entry.id) ?? [];
            if (!held.some((e) => e.row_id === id)) continue;
          } else if (!batchIds.has(id)) {
            continue;
          }
          const time = timeOf(rel, i);
          if (time === null && timed) continue;
          out.push({
            us: time?.us ?? null,
            view: {
              row: {
                row_id: id, relation: rel.info.name, time: time?.text ?? null, time_semantics: timeCol?.time_semantics ?? null,
                host: row[hostIx], summary: summaryOf(rel, i), mark: marks.get(id) ?? null,
                derived: isTrace(rel.info.name, rel.info.kind),
              },
              display_time: timeCol === null || time === null ? null : shown(timeCol, time.text),
            },
          });
        }
      }
      // The engine's order over the whole list, then the page: time ascending, untimed last, then relation, then row id.
      out.sort((x, y) => {
        if (x.us !== y.us) return x.us === null ? 1 : y.us === null ? -1 : x.us - y.us;
        if (x.view.row.relation !== y.view.row.relation) return x.view.row.relation < y.view.row.relation ? -1 : 1;
        return x.view.row.row_id - y.view.row.row_id;
      });
      // The mock finds no relation in more than the cap's rows, so it leaves none out.
      return { items: out.slice(a.offset, a.offset + a.limit).map((o) => o.view), truncated: out.length > a.offset + a.limit, left_out: [] };
    }),

  // saved views and presets
  views_list: (a) =>
    read(a.slot, a.queryId, () => {
      const all = theCase().views.filter((v) => !a.relation || globMatches(v.pattern, a.relation));
      return { items: all.slice(a.offset, a.offset + a.limit), truncated: a.offset + a.limit < all.length, skipped: [] };
    }),
  views_matching: (a) =>
    read(a.slot, a.queryId, () => {
      const names = relations().map((r) => r.info.name).sort();
      const all = theCase()
        .views.map((view) => ({ view, relations: names.filter((n) => globMatches(view.pattern, n)) }))
        .filter((m) => m.relations.length > 0)
        .sort((x, y) => Number(x.view.kind === "preset") - Number(y.view.kind === "preset") || (x.view.name < y.view.name ? -1 : x.view.name > y.view.name ? 1 : 0));
      return { items: all.slice(a.offset, a.offset + a.limit), truncated: a.offset + a.limit < all.length, skipped: [] };
    }),
  view_save: (a) =>
    write(["views"], () => {
      const c = theCase();
      const saved: SavedView = {
        id: c.nextViewId++, name: a.name, kind: a.kind, pattern: a.pattern, doc: a.doc,
        created_by: analyst(), created_at: NOW, updated_by: analyst(), updated_at: NOW,
      };
      c.views.push(saved);
      return saved;
    }),
  view_delete: (a) =>
    write(["views"], () => {
      const c = theCase();
      if (!c.views.some((v) => v.id === a.id)) fail("not_found", `no saved view ${a.id}`);
      c.views = c.views.filter((v) => v.id !== a.id);
      return null;
    }),
  view_apply: (a) =>
    read(a.slot, a.queryId, () => {
      const view = theCase().views.find((v) => v.id === a.id) ?? fail("not_found", `no saved view ${a.id}`);
      const rel = relationNamed(a.relation);
      const names = new Set(rel.columns.map((c) => c.name));
      const warnings = viewColumnsMissing(view.doc, names);
      const missing = (chip: Chip) => leaves(chip.filter).some((l) => !names.has(l.column));
      return {
        state: {
          relation: a.relation, chips: view.doc.chips.map((c) => (missing(c) ? { ...c, enabled: false } : c)),
          search: view.doc.search, hosts: view.doc.hosts, sort: view.doc.sort.filter((k) => names.has(k.column)), columns: null,
          highlight: [],
        },
        group_by: view.doc.group_by.filter((n) => names.has(n)),
        layout: view.doc.layout,
        colour_rules: view.doc.colour_rules.map((r) => (leaves(r.filter).some((l) => !names.has(l.column)) ? { ...r, enabled: false } : r)),
        warnings,
      };
    }),
  view_export: (a) =>
    read(a.slot, a.queryId, () => {
      if (!theCase().views.some((v) => v.id === a.id)) fail("not_found", `no saved view ${a.id}`);
      return null;
    }),
  view_import: () =>
    write(["views"], () => {
      const c = theCase();
      const doc = fx.viewsList().items[0].doc;
      const saved: SavedView = {
        id: c.nextViewId++, name: "Imported view", kind: "view", pattern: "mock_*", doc,
        created_by: analyst(), created_at: NOW, updated_by: analyst(), updated_at: NOW,
      };
      c.views.push(saved);
      return saved;
    }),

  // marks, tags and notes on rows
  mark_set: (a) =>
    write(MARKS, () => {
      const out = rec.markSet(theCase().records, mockRows, a.rows, a.kind ?? "suspicious", analyst());
      syncMarks(a.rows);
      return out;
    }),
  mark_clear: (a) =>
    write(MARKS, () => {
      const out = rec.markSet(theCase().records, mockRows, a.rows, "clear", analyst());
      syncMarks(a.rows);
      return out;
    }),
  tag_add: (a) => write(["tags"], () => rec.tagRows(theCase().records, mockRows, a.rows, a.tag, analyst(), true)),
  tag_remove: (a) => write(["tags"], () => rec.tagRows(theCase().records, mockRows, a.rows, a.tag, analyst(), false)),
  tags_list: (a) => read(a.slot, a.queryId, () => rec.tagsList(theCase().records, a.limit, a.offset)),
  note_add: (a) => write(["notes"], () => rec.noteAdd(theCase().records, mockRows, a.rowId, a.text, analyst())),
  note_delete: (a) =>
    write(["notes"], () => {
      rec.noteDelete(theCase().records, a.id, analyst());
      return null;
    }),
  notes_list: (a) => read(a.slot, a.queryId, () => rec.notesList(theCase().records, a.rowId, a.limit, a.offset)),

  // timeline entries and their evidence
  entries_list: (a) => read(a.slot, a.queryId, () => rec.entriesList(theCase().records, a.query, a.limit, a.offset)),
  entry_get: (a) => read(a.slot, a.queryId, () => rec.entryGet(theCase().records, a.id)),
  entry_new: (a) => write(ENTRY, () => rec.entryNew(theCase().records, a.edit, analyst())),
  entry_edit: (a) => write(ENTRY, () => rec.entryEdit(theCase().records, a.id, a.edit, analyst())),
  entry_status: (a) =>
    write(REVIEW, () => {
      const r = theCase().records;
      const entry = rec.entryStatus(r, a.id, a.status, analyst());
      syncMarks(rec.evidenceRows(r, a.id));
      return entry;
    }),
  entry_delete: (a) =>
    write(EVIDENCE, () => {
      const r = theCase().records;
      const rows = rec.evidenceRows(r, a.id);
      rec.entryDelete(r, a.id, analyst());
      syncMarks(rows);
      return null;
    }),
  rows_promote: (a) =>
    write(EVIDENCE, () => {
      const out = rec.promote(theCase().records, mockRows, a.rows, analyst());
      syncMarks(a.rows);
      return out;
    }),
  rows_attach: (a) =>
    write(EVIDENCE, () => {
      const out = rec.attachRows(theCase().records, mockRows, a.entryId, a.rows, analyst());
      syncMarks(a.rows);
      return out;
    }),
  evidence_detach: (a) =>
    write(REVIEW, () => {
      rec.detach(theCase().records, a.entryId, a.rowId, analyst());
      syncMarks([a.rowId]);
      return null;
    }),
  evidence_list: (a) => read(a.slot, a.queryId, () => rec.evidenceList(theCase().records, a.entryId, a.limit, a.offset)),

  // host, account and IOC records
  records_list: (a) => read(a.slot, a.queryId, () => rec.recordsList(theCase().records, a.query, a.limit, a.offset)),
  record_get: (a) => read(a.slot, a.queryId, () => rec.recordGet(theCase().records, a.kind, a.id)),
  record_upsert: (a) => write(RECORD, () => rec.recordUpsert(theCase().records, a.spec, analyst())),
  record_delete: (a) =>
    write(RECORD, () => {
      rec.recordDelete(theCase().records, a.kind, a.id, analyst());
      return null;
    }),
  record_merge: (a) =>
    write(RECORD, () => {
      rec.recordMerge(theCase().records, a.kind, a.fromId, a.intoId, analyst());
      return null;
    }),
  record_status: (a) =>
    write(["records"], () => {
      rec.recordStatus(theCase().records, a.kind, a.id, a.status, analyst());
      return null;
    }),
  record_link: (a) =>
    write(LINK, () => {
      rec.recordLink(theCase().records, a.entryId, a.kind, a.recordId, analyst(), true);
      return null;
    }),
  record_unlink: (a) =>
    write(LINK, () => {
      rec.recordLink(theCase().records, a.entryId, a.kind, a.recordId, analyst(), false);
      return null;
    }),
  record_entries: (a) =>
    read(a.slot, a.queryId, () => rec.recordEntries(theCase().records, a.kind, a.id, a.limit, a.offset)),

  // reads over a row, an IOC, an account, the history
  // The engine's recorded pages of the entry `candidatesOf` names, looked up by what was asked (`rec.entryCandidates`).
  entry_candidates: (a) =>
    read(a.slot, a.queryId, () => {
      const recorded =
        fx.entryCandidates().find((e) => e.name === candidatesOf) ??
        fail("invalid", `the mock has no recorded candidates named ${JSON.stringify(candidatesOf)}`);
      return rec.entryCandidates(theCase().records, recorded, a.entryId, a.limit, a.after ?? null);
    }),
  ioc_sightings: (a) => read(a.slot, a.queryId, () => rec.sightings(theCase().records, mockRows, a.id)),
  ioc_type_counts: (a) => read(a.slot, a.queryId, () => rec.iocTypeCounts(theCase().records)),
  logon_summary: (a) => read(a.slot, a.queryId, () => rec.logonSummary(theCase().records, mockRows, a.id)),
  history_list: (a) =>
    read(a.slot, a.queryId, () => rec.historyList(theCase().records, a.targetKind ?? null, a.targetId ?? null, a.limit, a.offset)),

  // the record exports: reads and jobs, as the grid's export is
  export_timeline: recordExport,
  export_workbook: recordExport,
  export_report: recordExport,

  // the Overview
  host_cards: (a) => read(a.slot, a.queryId, () => fx.hostCards()),
  coverage: (a) => read(a.slot, a.queryId, () => fx.coverage()),
  attention: (a) => read(a.slot, a.queryId, () => fx.attention()),

  // Find everywhere
  find_run: findRun,
  find_row_ids: (a) =>
    read(a.slot, a.queryId, () => {
      const found = recordedFindOf(a.request)?.row_ids ?? fx.findRowIdsIp();
      const n = found.ids.length;
      // In the engine's words (`find_row_ids_within`): the count, then the line of each relation left out of it.
      const notes = found.left_out.map((r) => ` ${leftOutNote(r)}`).join("");
      if (n > a.cap) fail("invalid", `mark all hits takes at most ${a.cap.toLocaleString("en-US")} rows; this find has ${n.toLocaleString("en-US")}.${notes}`);
      return found;
    }),

  // Stack: the engine's recorded answers, looked up by what was asked (`recordedStack`); a request the recorder did not
  // make is refused, saying so, rather than answered with another stack's numbers.
  stack: (a) =>
    read(a.slot, a.queryId, () => {
      const s = recordedStack(a.state, a.by, a.order).stack;
      return { ...s, rows: s.rows.slice(a.offset, a.offset + a.limit), truncated: a.offset + a.limit < s.distinct };
    }),
  stack_sql: (a) => read(a.slot, a.queryId, () => recordedStack(a.state, a.by, a.order).sql),
  stack_open_chips: (a) =>
    read(a.slot, a.queryId, () => {
      // The chips do not depend on the order: any recorded order of the same columns over the same state has them.
      const open = recordedStacks(a.state, a.by).flatMap((r) => r.opens).find((o) => o.key === a.key);
      return open?.chips ?? fail("not_found", "no combination of the stack has that key: its rows changed");
    }),
  stack_export: (a) => exportJob(a, () => recordedStack(a.state, a.by, a.order).stack.distinct),

  // SQL: the engine's recorded answers, looked up by text. A text the recorder ran (Review Focus 1's forms, a missing
  // relation, a placeholder value bound inert) answers as the engine did; any other answers the recorded query's rows.
  // A check of a text the recorder checked is the engine's, placeholders included; any other passes what starts as a
  // SELECT or WITH and names the placeholders the mock's approximation finds (`approximateParams`, ruling R-15b).
  sql_run: (a) =>
    read(a.slot, a.queryId, () => {
      const hit = recordedRun(a.sql, a.params);
      if (hit?.error) fail(hit.error.code as CmdCode, hit.error.message);
      const r = hit?.result ?? fx.sqlRunChannels();
      return { ...r, rows: r.rows.slice(a.offset, a.offset + a.limit), truncated: a.offset + a.limit < r.rows.length };
    }),
  sql_check: (a) =>
    read(a.slot, a.queryId, () =>
      recordedCheck(a.sql) ?? { ...(/^\s*(select|with)\b/i.test(a.sql) ? fx.sqlCheckOk() : fx.sqlCheckRefused()), params: approximateParams(a.sql) },
    ),
  sql_export: (a) => exportJob(a, () => fx.sqlRunChannels().rows.length),
  schema_describe: (a) => read(a.slot, a.queryId, () => fx.schemaDescribe()),

  // the notebook
  // Copies, as the app's answer is serialised: a later edit in memory never reaches an answer already drawn.
  notebook_list: (a) =>
    read(a.slot, a.queryId, () => structuredClone([...fx.notebookList().filter((q) => q.set === "starter"), ...theCase().notebook])),
  notebook_add: (a) =>
    write(NOTEBOOK, () => {
      const c = theCase();
      const id = c.nextNotebookId++;
      c.notebook.push({
        id, set: "case", key: `case:${id}`, title: a.title, sql: a.sql, description: a.description, params: recordedParams(a.sql),
        check: null, needs: [], agent: false, created_by: analyst(), stack: false,
      });
      return id;
    }),
  notebook_edit: (a) =>
    write(NOTEBOOK, () => {
      const q = notebookQuery(a.id);
      const [title, sql, description] = [a.title ?? null, a.sql ?? null, a.description ?? null];
      if (title === null && sql === null && description === null) fail("invalid", "nothing to change");
      if (title !== null) q.title = title;
      if (sql !== null) {
        q.sql = sql;
        q.params = recordedParams(sql);
      }
      if (description !== null) q.description = description;
      return null;
    }),
  notebook_move: (a) =>
    write(NOTEBOOK, () => {
      const c = theCase();
      const q = notebookQuery(a.id);
      if (a.position >= c.notebook.length) fail("invalid", `position ${a.position} is past the last, ${c.notebook.length - 1}`);
      c.notebook = c.notebook.filter((x) => x !== q);
      c.notebook.splice(a.position, 0, q);
      return null;
    }),
  notebook_remove: (a) =>
    write(NOTEBOOK, () => {
      const q = notebookQuery(a.id);
      theCase().notebook = theCase().notebook.filter((x) => x !== q);
      return null;
    }),
  // The mock has no files: an import replays the engine's recorded import of a file of the same name (its report and the
  // queries it added, or its refusal), and an export, a read, answers the count it would write.
  notebook_import: (a) =>
    write(NOTEBOOK, () => {
      const name = a.path.split(/[\\/]/).pop() ?? a.path;
      const r = fx.notebookImportAnswers().find((x) => x.file === name) ?? fail("invalid", `the mock has no recorded import of ${name}`);
      if (r.error !== null) fail(r.error.code as CmdCode, r.error.message);
      const c = theCase();
      for (const q of r.added) {
        // Only the id is the mock's own, so a file imported twice adds its queries twice, as the engine would.
        const id = c.nextNotebookId++;
        c.notebook.push({ ...q, id, key: `case:${id}` });
      }
      return r.report ?? fail("internal", `the recorded import of ${name} has neither a report nor an error`);
    }),
  notebook_export: (a) => read(a.slot, a.queryId, () => theCase().notebook.length),

  // settings (the file in the app's config folder, not the case: no `case-changed`)
  settings_get: () => ({ settings, damaged: null, actor: analyst() }),
  settings_update: (a) => {
    // The same refusal as the backend's `Settings::check`.
    if (a.settings.analyst !== null && !/^[A-Za-z0-9._-]{1,64}$/.test(a.settings.analyst))
      fail("invalid", "an analyst name is 1 to 64 characters of A-Z a-z 0-9 . _ -");
    // As the backend: the recent list and the output folders are its own, so the ones sent are ignored.
    settings = {
      ...a.settings,
      recent: settings.recent,
      processing: { ...a.settings.processing, output_by_case: settings.processing.output_by_case },
    };
    return { settings, damaged: null, actor: analyst() };
  },
  recent_clear: () => {
    settings = { ...settings, recent: [] };
    return { settings, damaged: null, actor: analyst() };
  },
  recent_remove: (a) => {
    settings = { ...settings, recent: settings.recent.filter((p) => p !== a.path) };
    return { settings, damaged: null, actor: analyst() };
  },

  // processing checks (the mock has no suite: a current binary unless its path names an old one, and a config with
  // two profiles whose only finding is a profile it does not have)
  processing_check_binary: (a) => {
    if (a.path === "") fail("invalid", "the TriageSuite binary path is 1 to 4096 characters");
    if (/old/i.test(a.path))
      return { ok: false, version: "0.1.0", protocol: 0, tools: false, message: `TriageSuite at ${a.path} is too old for this OxideLens; rebuild it` };
    return { ok: true, version: "0.3.0-mock", protocol: 1, tools: true, message: null };
  },
  processing_found_binary: () => foundBinary,
  processing_check_config: (a) => {
    if (a.binary === "") fail("invalid", "the TriageSuite binary path is 1 to 4096 characters");
    if (a.config === "") fail("invalid", "the config path is 1 to 4096 characters");
    const profiles = ["full", "quick"];
    const profile = a.profile ?? null;
    const findings: ConfigReport["findings"] =
      profile !== null && !profiles.includes(profile)
        ? [{ severity: "error", code: "unknown_profile", tool: null, key: "profile", message: `the config has no profile ${profile}` }]
        : [];
    const tools = Object.keys(TOOL_RELEASES).map((tool) => ({
      tool, enabled: true, version: installedTools.get(tool) ?? null, rules: null, ...toolBin(tool),
    }));
    return { config: a.config ?? null, profile, profiles, findings, tools };
  },
  // The mock opens nothing; it refuses the config the backend would.
  processing_open: (a) => {
    if (a.kind === "config") {
      const config = settings.processing.config;
      if (config === null) return fail("invalid", "no TOML is configured");
      if (!/\.toml$/i.test(config)) return fail("invalid", `Open in editor opens a .toml file; ${config} is not one`);
      if (!mockFiles.has(config)) return fail("not_found", `the TOML at ${config} is not there`);
      return null;
    }
    if (!current) return fail("no_case", "no case is open");
    if (a.id === undefined || a.id === null) return fail("invalid", "process logs are an item's: name the item");
    if (processing.itemDir(a.id) === null) return fail("not_found", "the item has no output folder yet");
    return null;
  },
  processing_create_config_from_example: (a) => {
    if (a.path === "") fail("invalid", "the config path is 1 to 4096 characters");
    if (!/^(\/|[A-Za-z]:[\\/]|\\\\)/.test(a.path)) fail("invalid", "the config path must be an absolute path");
    if (!/\.toml$/i.test(a.path)) fail("invalid", "the config path must end in .toml, so Open in editor can open it");
    if (mockFiles.has(a.path)) fail("refused", `${a.path} already exists; Create from example does not overwrite a file`);
    mockFiles.add(a.path);
    return null;
  },

  // the processing queue: the open case's, scripted by `processing.ts` (no TriageSuite runs)
  processing_state: () => queueView(),
  processing_add: (a) => {
    theCase();
    const binary = settings.processing.binary ?? foundBinary?.path ?? null;
    if (binary === null) return fail("invalid", "choose the TriageSuite binary in Settings before adding a capture");
    processing.add(a.paths, settings.processing.profile);
    return queueView();
  },
  processing_set_options: (a) => (theCase(), processing.setOptions(a.id, a.options), queueView()),
  processing_set_output: (a) => {
    theCase();
    if (!/^(\/|[A-Za-z]:[\\/]|\\\\)/.test(a.parent)) fail("invalid", "the output folder must be an absolute path");
    settings = {
      ...settings,
      processing: { ...settings.processing, output_by_case: { ...settings.processing.output_by_case, [MOCK_CASE_ID]: a.parent } },
    };
    processing.parent = a.parent;
    processing.notify();
    return queueView();
  },
  processing_run_queue: () => {
    theCase();
    // As Rust: the queue starts without an output folder; preflight blocks each item until one is chosen.
    processing.parent = outputParent();
    processing.run();
    return null;
  },
  processing_cancel: (a) => (theCase(), processing.cancel(a.id), null),
  processing_retry: (a) => (theCase(), processing.retry(a.id, a.failedOnly), null),
  processing_remove: (a) => (theCase(), processing.remove(a.id), null),
  processing_log_tail: (a) => (theCase(), processing.logTail(a.id)),
  processing_quit_confirmed: () => (processing.quit(), null),

  // Hayabusa and Takajo (the mock has neither until it is asked to install them, and then both)
  tools_status: () => ({
    folder: "/mock/tools",
    tools: Object.entries(TOOL_RELEASES).map(([tool, latest_version]) => ({
      tool, installed_version: installedTools.get(tool) ?? null, latest_version, ...toolBin(tool),
    })),
    note: null,
  }),
  tools_install: (a) => {
    if (a.from?.length === 0) fail("invalid", "choose 1 to 16 zips to install from");
    const tools = Object.entries(TOOL_RELEASES).map(([tool, version]) => {
      const status = installedTools.has(tool) ? ("current" as const) : ("installed" as const);
      mockEmit("tools-progress", { line: `installing ${tool} ${version}` });
      installedTools.set(tool, version);
      return { tool, status, version, previous: null, bin: toolBin(tool).bin, sha256: null, message: null };
    });
    return { tools, rules: null, refused: [], findings: [] };
  },
  tools_update_rules: () => {
    if (!installedTools.has("hayabusa"))
      return { status: "skipped", newest_utc: null, sha256: null, message: "Hayabusa is not installed, so it has no rules to update" };
    mockEmit("tools-progress", { line: "hayabusa: updating the rules" });
    return { status: "updated", newest_utc: toolBin("hayabusa").rules_newest_utc, sha256: null, message: null };
  },

  // cancelling
  query_cancel: (a) => {
    for (const id of a.queryIds) if ([...slotQuery.values()].includes(id)) cancelled.add(id);
    return null;
  },

  // the review queue: the recorded agent's case's, replayed
  review_queue: (a) =>
    read(a.slot, a.queryId, () => rev.reviewQueue(theCase().review, a.kind ?? null, a.agent ?? null, a.limit, a.offset)),
  review_counts: (a) => read(a.slot, a.queryId, () => rev.reviewCounts(theCase().review)),
  review_accept: (a) => write(DECIDE, () => rev.reviewDecide(theCase().review, a.item, true, a.editedAfter ?? null, fail)),
  review_reject: (a) => write(DECIDE, () => rev.reviewDecide(theCase().review, a.item, false, null, fail)),
  proposal_show: (a) => read(a.slot, a.queryId, () => rev.proposalShow(theCase().review, a.id, fail)),
  batch_rows: (a) =>
    read(a.slot, a.queryId, () => rev.batchRows(theCase().review, a.id, a.limit, a.offset, recordedRowId, fail)),

  // the agent bridge: the mock serves none, and no request ever reached it
  activity_list: () => [],
  bridge_status: () => ({ serving: false, port: null, agent_working: null, last_agent: null }),
};

function outputParent(): string | null {
  return current ? (settings.processing.output_by_case[MOCK_CASE_ID] ?? null) : null;
}

/** The open case's queue; empty with no case open, as the app's. */
function queueView(): QueueView {
  if (!current) return { output_parent: null, running: false, items: [] };
  processing.parent = outputParent();
  return processing.view(outputParent());
}

/** Every command the mock answers: sorted, and (by the type of `handlers`) every command of the contract. */
export const MOCK_COMMANDS: readonly string[] = Object.keys(handlers).sort();

export async function mockCall<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  const handler = (handlers as Record<string, ((a: never) => unknown) | undefined>)[cmd];
  if (!handler) return fail("internal", `the mock backend has no command ${cmd}`);
  return (await handler((args ?? {}) as never)) as T;
}
