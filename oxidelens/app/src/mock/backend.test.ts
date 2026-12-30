import { describe, expect, it, vi } from "vitest";
import apiSource from "../api.ts?raw";
import { COMMANDS } from "../contract/generated/commands";
import type { CaseSummary } from "../contract/generated/CaseSummary";
import type { GridPage } from "../contract/generated/GridPage";
import type { GridState } from "../contract/generated/GridState";
import type { Histogram } from "../contract/generated/Histogram";
import type { Listing } from "../contract/generated/Listing";
import type { GroupView } from "../contract/generated/GroupView";
import type { ValueCount } from "../contract/generated/ValueCount";
import type { MergedView } from "../contract/generated/MergedView";
import type { Command, CommandArgs } from "../contract/generated/commands";
import type { Candidate } from "../contract/generated/Candidate";
import type { CandidateKey } from "../contract/generated/CandidateKey";
import type { CaseRecord } from "../contract/generated/CaseRecord";
import type { Entry } from "../contract/generated/Entry";
import type { Evidence } from "../contract/generated/Evidence";
import type { PromoteOutcome } from "../contract/generated/PromoteOutcome";
import type { Proposal } from "../contract/generated/Proposal";
import type { RemovalPreview } from "../contract/generated/RemovalPreview";
import type { RemoveReport } from "../contract/generated/RemoveReport";
import type { ReviewCounts } from "../contract/generated/ReviewCounts";
import type { ReviewItem } from "../contract/generated/ReviewItem";
import type { Settings } from "../contract/generated/Settings";
import type { QueueView } from "../contract/generated/QueueView";
import {
  MOCK_COMMANDS, advanceMockProcessing, mockCall, mockOn, moreCodePointsThan, resetMock, setMockFindDelay, setMockLatency, setMockMarks,
  setMockRecorded, utcMicros,
} from "./backend";
import type { RowView } from "../contract/generated/RowView";
import type { FindProgress } from "../contract/generated/FindProgress";
import type { FindRequest } from "../contract/generated/FindRequest";
import type { FindResult } from "../contract/generated/FindResult";
import type { NotebookQuery } from "../contract/generated/NotebookQuery";
import type { SqlCheck } from "../contract/generated/SqlCheck";
import { MAX_HIGHLIGHTS } from "../contract/generated/limits";
import {
  HOSTILE, HOSTILE_RECORD, HAYABUSA_COLUMNS, HAYABUSA_FIRST_ID, EVENT_COLUMNS, EVENT_ROWS, eventRows, hayabusaRows,
} from "./generated";
import { hostsSeenOrder } from "./records";
import { FIXTURES } from "../test/fixtures";
import { traceRelation } from "../test/traces";

const apiCommands = [...apiSource.matchAll(/\bcall(?:<[^(]*>)?\(\s*"([a-z_]+)"/g)].map((m) => m[1]);

const state = (over: Partial<GridState> = {}): GridState => ({
  relation: "mock_events",
  chips: [],
  search: { text: "", regex: false, case_sensitive: false, mode: "filter" },
  hosts: [],
  sort: [],
  columns: null,
  highlight: [],
  ...over,
});
const opts = { zone: "UTC", rules: [] };
const FIND: FindRequest = { value: "203.0.113.7", mode: "contains", hosts: [], from: null, to: null, relations: [], break_down: [] };
const q = (slot: string, queryId = `q-${Math.random()}`) => ({ slot, queryId });
const rejection = async (p: Promise<unknown>) => p.then(() => null, (e: unknown) => e);

/**
 * How many code points `work` reads out of `text` by iterating it. A spread, a `for…of` and a hand-driven iterator all
 * go through `String.prototype[Symbol.iterator]`, so each code point any of them takes is counted.
 */
async function codePointsRead(text: string, work: () => unknown): Promise<number> {
  const iterate = String.prototype[Symbol.iterator];
  let read = 0;
  const spy = vi.spyOn(String.prototype, Symbol.iterator).mockImplementation(function (this: string) {
    const points = iterate.call(this);
    if (this !== text) return points;
    const next = points.next.bind(points);
    points.next = () => {
      const step = next();
      if (step.done !== true) read += 1;
      return step;
    };
    return points;
  });
  try {
    await work();
  } finally {
    spy.mockRestore();
  }
  return read;
}

describe("mock backend", () => {
  it("answers exactly the commands api.ts calls, each a command of the contract", () => {
    expect(apiCommands.length).toBe(COMMANDS.length);
    expect([...new Set(apiCommands)].sort()).toEqual([...MOCK_COMMANDS].sort());
    for (const cmd of MOCK_COMMANDS) expect(COMMANDS as readonly string[]).toContain(cmd);
    expect(new Set(MOCK_COMMANDS).size).toBe(COMMANDS.length);
  });

  it("refuses an unknown command and every read before a case is open", async () => {
    expect(await rejection(mockCall("nope"))).toMatchObject({ code: "internal" });
    expect(await rejection(mockCall("case_summary", q("s")))).toMatchObject({ code: "no_case" });
    expect(await rejection(mockCall("grid_page", { ...q("g"), state: state(), limit: 5, offset: 0, options: opts }))).toMatchObject({
      code: "no_case",
    });
  });

  it("opens a case that lists the mock relations", async () => {
    const summary = await mockCall<CaseSummary>("case_open", { path: "/cases/acme.case.duckdb" });
    // Its generated relations, then the recorded case's, which the recorded Overview names.
    const recorded = FIXTURES.overview_relations().map((r) => r.info.name);
    expect(recorded).toEqual(FIXTURES.coverage().rows.map((r) => r.relation));
    expect(summary.relations.map((r) => r.name)).toEqual(["mock_events", "mock_hayabusa", ...recorded]);
    expect(summary.relations[0].rows).toBe(EVENT_ROWS);
    expect(summary.relations[0].primary_time).toBe("TimeCreated");
    expect(await mockCall("case_close")).toBeNull();
    expect(await rejection(mockCall("case_summary", q("s")))).toMatchObject({ code: "no_case" });
  });
});

describe("the marked worklist", () => {
  it("orders the marked rows of every relation by time, then pages them", async () => {
    await mockCall<CaseSummary>("case_open", { path: "/cases/acme.case.duckdb" });
    // Events 1, 2 and 5 fall at 02:14:03, 02:14:25 and 02:15:07; the first two Hayabusa rows at 02:14:00 and
    // 02:19:12, so the two relations interleave.
    const [h1, h2] = [HAYABUSA_FIRST_ID, HAYABUSA_FIRST_ID + 1];
    setMockMarks([[1, "malicious"], [2, "suspicious"], [5, "agent_malicious"], [h1, "suspicious"], [h2, "malicious"]]);
    const page = (offset: number, limit: number) =>
      mockCall<Listing<MergedView>>("merged_page", {
        ...q("m"), source: { marked: { marks: ["suspicious", "malicious", "agent_malicious"] } }, limit, offset, zone: "UTC",
      });
    const all = await page(0, 10);
    expect(all.items.map((v) => v.row.row_id)).toEqual([h1, 1, 2, 5, h2]);
    expect(all.truncated).toBe(false);
    // A page boundary inside the interleaving.
    const second = await page(2, 2);
    expect(second.items.map((v) => v.row.row_id)).toEqual([2, 5]);
    expect(second.truncated).toBe(true);
    const only = await mockCall<Listing<MergedView>>("merged_page", {
      ...q("m"), source: { marked: { marks: ["malicious"] } }, limit: 10, offset: 0, zone: "UTC",
    });
    expect(only.items.map((v) => [v.row.row_id, v.row.mark])).toEqual([[1, "malicious"], [h2, "malicious"]]);
    await mockCall("case_close");
  });

  it("lists a row with no time last, with a null time, as the engine does; never around a time", async () => {
    await mockCall<CaseSummary>("case_open", { path: "/cases/acme.case.duckdb" });
    // retriage_timezoneinfo_system (recorded) has no primary time; its first row is WS01's TimeZoneKeyName.
    const untimed = await mockCall<GridPage>("grid_page", { ...q("g"), state: state({ relation: "retriage_timezoneinfo_system" }), limit: 10, offset: 0, options: opts });
    const [u] = untimed.row_ids;
    setMockMarks([[u, "suspicious"], [1, "suspicious"], [HAYABUSA_FIRST_ID, "suspicious"]]);
    const marked = await mockCall<Listing<MergedView>>("merged_page", {
      ...q("m"), source: { marked: { marks: ["suspicious"] } }, limit: 10, offset: 0, zone: "UTC",
    });
    expect(marked.items.map((v) => v.row.row_id)).toEqual([HAYABUSA_FIRST_ID, 1, u]);
    const last = marked.items[2];
    expect([last.row.relation, last.row.time, last.row.time_semantics, last.display_time]).toEqual(["retriage_timezoneinfo_system", null, null, null]);

    // A find that hits it lists it too, after every timed hit.
    const found = await mockCall<Listing<MergedView>>("merged_page", {
      ...q("f"), source: { find: { value: "Eastern Standard Time", mode: "exact", hosts: [], from: null, to: null } }, limit: 10, offset: 0, zone: "UTC",
    });
    expect(found.items.map((v) => [v.row.row_id, v.row.time])).toEqual([[u, null]]);
    // Its summary is the engine's fallback: the first non-empty values of its plain data columns.
    expect(found.items[0].row.summary).toBe("TimeZoneKeyName · Eastern Standard Time");
    expect(last.row.summary).toBe("TimeZoneKeyName · Eastern Standard Time");

    // A find over a time range is the engine's recorded list, not the mock's own filter (ruling R-12d): below.

    // A row with no time is never within a window around one.
    const around = await mockCall<Listing<MergedView>>("merged_page", {
      ...q("a"), source: { around: { host: "WS01", at: "2026-01-05T02:14:00Z", window_seconds: 3600 } }, limit: 1000, offset: 0, zone: "UTC",
    });
    expect(around.items.some((v) => v.row.relation === "retriage_timezoneinfo_system")).toBe(false);
    await mockCall("case_close");
  });

  it("answers the conversion-failure filter from the cells the engine flagged", async () => {
    await mockCall<CaseSummary>("case_open", { path: "/cases/acme.case.duckdb" });
    const chip = { id: "cf", label: "TimeCreated did not convert", enabled: true, origin: "advanced" as const,
      filter: { column: "TimeCreated", op: "conversion_failed" as const, value: null, case_sensitive: false } };
    const page = await mockCall<GridPage>("grid_page", { ...q("g"), state: state({ relation: "evtxtriage_events", chips: [chip] }), limit: 10, offset: 0, options: opts });
    const t = page.columns.findIndex((c) => c.name === "TimeCreated");
    expect(page.row_ids).toHaveLength(1);
    expect(page.cells[0][t]).toMatchObject({ text: "not-a-time", failed: true, display: null });
    // The generated relations convert every cell.
    const none = await mockCall<GridPage>("grid_page", { ...q("g2"), state: state({ chips: [chip] }), limit: 10, offset: 0, options: opts });
    expect(none.row_ids).toEqual([]);
    await mockCall("case_close");
  });
});

describe("the recorded relations in a merged list", () => {
  const merged = (source: CommandArgs["merged_page"]["source"]) =>
    mockCall<Listing<MergedView>>("merged_page", { ...q("m"), source, limit: 1000, offset: 0, zone: "UTC" });
  const find = (value: string, from: string | null, to: string | null) => merged({ find: { value, mode: "exact", hosts: [], from, to, relations: [], break_down: [] } });
  /** The row ids of a recorded relation, in the recorded rows' order. */
  const idsOf = async (relation: string) =>
    (await mockCall<GridPage>("grid_page", { ...q("g"), state: state({ relation }), limit: 1000, offset: 0, options: opts })).row_ids;

  it("says of every row what the engine recorded: its summary, and a time only where the engine has one", async () => {
    await mockCall<CaseSummary>("case_open", { path: "/cases/acme.case.duckdb" });
    const recorded = FIXTURES.overview_relations();
    const expected: Array<{ id: number; relation: string; summary: string; us: number | null }> = [];
    for (const r of recorded) {
      const ids = await idsOf(r.info.name);
      expect([r.summary.length, r.time_us.length, ids.length], r.info.name).toEqual([r.rows.length, r.rows.length, r.rows.length]);
      ids.forEach((id, i) => expected.push({ id, relation: r.info.name, summary: r.summary[i], us: r.time_us[i] }));
    }
    setMockMarks(expected.map((e) => [e.id, "suspicious"]));
    const listed = (await merged({ marked: { marks: ["suspicious"] } })).items;
    const byId = new Map(listed.map((v) => [v.row.row_id, v]));
    for (const e of expected) {
      const v = byId.get(e.id)!;
      expect(v.row.summary, `${e.relation} ${e.id}`).toBe(e.summary);
      expect(v.row.time === null, `${e.relation} ${e.id}`).toBe(e.us === null);
      expect(v.display_time === null, `${e.relation} ${e.id}`).toBe(e.us === null);
    }
    // The engine's order: time ascending, the untimed last, then relation, then row id.
    const order = [...expected].sort(
      (x, y) => (x.us === y.us ? 0 : x.us === null ? 1 : y.us === null ? -1 : x.us - y.us) || (x.relation < y.relation ? -1 : x.relation > y.relation ? 1 : x.id - y.id),
    );
    expect(listed.map((v) => v.row.row_id)).toEqual(order.map((e) => e.id));
    // The fixture has what this proves: a time that is written but did not convert, which the engine has as no time.
    const events = recorded.find((r) => r.info.name === "evtxtriage_events")!;
    const t = events.columns.findIndex((c) => c.name === "TimeCreated");
    expect(events.rows.map((row, i) => [row[t], events.time_us[i]])).toContainEqual(["not-a-time", null]);
    await mockCall("case_close");
  });

  it("gives the cleared-log row the engine's summary, in a list and in the detail pane", async () => {
    await mockCall<CaseSummary>("case_open", { path: "/cases/acme.case.duckdb" });
    const events = FIXTURES.overview_relations().find((r) => r.info.name === "evtxtriage_events")!;
    const eventId = events.columns.findIndex((c) => c.name === "EventId");
    const cleared = events.rows.findIndex((row) => row[eventId] === "1102");
    // The engine's `SUMMARY` columns for this relation (catalog/appmap.rs): Channel, EventId, MapDescription, UserName.
    expect(events.summary[cleared]).toBe("Security · 1102 · Audit log cleared · svc_backup");
    const rows = (await find("1102", null, null)).items.filter((v) => v.row.relation === "evtxtriage_events");
    expect(rows.map((v) => v.row.summary)).toEqual([events.summary[cleared], events.summary[cleared]]);
    const view = await mockCall<RowView>("row_view", { ...q("d"), rowId: rows[0].row.row_id, zone: "UTC" });
    expect(view.summary).toBe(events.summary[cleared]);
    await mockCall("case_close");
  });

  // Final review Minor (T13, ruling R-12d): the mock works out no time range. A find over a range answers the engine's
  // recorded merged list of exactly that request (`find_ranged.json`); any other range is refused, saying so.
  it("answers a find over a time range with the engine's recorded list, and refuses a range it has none for", async () => {
    await mockCall<CaseSummary>("case_open", { path: "/cases/acme.case.duckdb" });
    const recorded = FIXTURES.find_ranged();
    const { value, from, to } = recorded.request;
    expect(from !== null && to !== null).toBe(true);
    const listed = await find(value, from, to);
    expect(listed.items.map((v) => [v.row.row_id, v.row.relation, v.row.time, v.row.summary])).toEqual(
      recorded.merged.items.map((v) => [v.row.row_id, v.row.relation, v.row.time, v.row.summary]),
    );
    // Paged as the engine pages it.
    expect((await mockCall<Listing<MergedView>>("merged_page", { ...q("p"), source: { find: recorded.request }, limit: 1, offset: 1, zone: "UTC" })).items).toEqual([]);
    // Any other range, even one that would hold the same rows, is not worked out.
    for (const [f, t] of [[from, null], [null, to], ["2026-01-05T02:00:00Z", "2026-01-05T03:00:00Z"]] as const) {
      expect(await rejection(find(value, f, t)), `${f} ${t}`).toMatchObject({ code: "invalid", message: expect.stringContaining("the mock has no recorded find") });
    }
    await mockCall("case_close");
  });
  it("answers from a row's recorded time, not from what its cell says", async () => {
    // The recorded case has no row whose cell and recorded time disagree, so this one is patched in memory: three
    // PETriage rows whose cells say 02:00, 03:00 and 04:00 and whose recorded times are 01:00, 06:00 and 05:00.
    const relations = FIXTURES.overview_relations();
    const pe = relations.find((r) => r.info.name === "petriage_timeline")!;
    const [t, exe] = ["RunTime", "ExecutableName"].map((name) => pe.columns.findIndex((c) => c.name === name));
    const HOUR = 3_600_000_000;
    const midnight = 1_767_571_200_000_000; // 2026-01-05T00:00:00Z
    const patched: Array<[cell: string, hour: number]> = [
      ["2026-01-05T02:00:00.0000000Z", 1], ["2026-01-05T03:00:00.0000000Z", 6], ["2026-01-05T04:00:00.0000000Z", 5],
    ];
    pe.rows = patched.map(([cell]) => pe.rows[0].map((v, i) => (i === t ? cell : i === exe ? "PROBE.EXE" : v)));
    pe.time_us = patched.map(([, hour]) => midnight + hour * HOUR);
    pe.summary = patched.map(([cell]) => `PROBE.EXE at ${cell}`);
    pe.failed = [];
    pe.info.rows = patched.length;
    expect(patched.map(([cell]) => utcMicros(cell))).not.toEqual(pe.time_us);
    setMockRecorded(relations);
    await mockCall<CaseSummary>("case_open", { path: "/cases/acme.case.duckdb" });
    const cells = async (from: string | null, to: string | null) =>
      (await find("PROBE.EXE", from, to)).items.filter((v) => v.row.relation === "petriage_timeline").map((v) => v.row.time!.slice(11, 16));

    // The order is the recorded times' (01:00, 05:00, 06:00); by their cells it would be 02:00, 03:00, 04:00.
    expect(await cells(null, null)).toEqual(["02:00", "04:00", "03:00"]);
    await mockCall("case_close");

    // The patch lasts until the mock is reset.
    resetMock();
    setMockLatency(0);
    await mockCall<CaseSummary>("case_open", { path: "/cases/acme.case.duckdb" });
    expect(await cells(null, null)).toEqual([]);
    await mockCall("case_close");
  });

  it("works a time out itself once a recorded relation's primary time is changed here", async () => {
    await mockCall<CaseSummary>("case_open", { path: "/cases/acme.case.duckdb" });
    // The recorded times are TimeCreated's; with another column as the primary time they say nothing of it.
    await mockCall("primary_time_set", { relation: "evtxtriage_events", column: "MapDescription", sqlType: "TIMESTAMP", semantics: "utc" });
    const moved = (await find("1102", null, null)).items.filter((v) => v.row.relation === "evtxtriage_events");
    expect(moved.map((v) => v.row.time)).toEqual([null, null]);
    await mockCall("primary_time_set", { relation: "evtxtriage_events", column: "TimeCreated" });
    const back = (await find("1102", null, null)).items.filter((v) => v.row.relation === "evtxtriage_events");
    expect(back.map((v) => v.row.time)).toEqual(["2026-01-05T02:33:20.4610000Z", "2026-01-05T02:33:20.4610000Z"]);
    await mockCall("case_close");
  });
});

describe("utcMicros", () => {
  it("gives every recorded time the microseconds the engine gave it", () => {
    let timed = 0;
    for (const r of FIXTURES.overview_relations()) {
      const t = r.columns.findIndex((c) => c.name === r.info.primary_time);
      r.rows.forEach((row, i) => {
        const text = t < 0 ? null : row[t];
        expect(text === null ? null : utcMicros(text), `${r.info.name} row ${i}: ${text}`).toBe(r.time_us[i]);
        if (r.time_us[i] !== null) timed += 1;
      });
    }
    // Rows written with seven fractional digits and with six, and rows the engine has no time for.
    expect(timed).toBe(18);
  });

  it("is total: UTC text gives a number, anything else null", () => {
    expect(utcMicros("1970-01-01T00:00:00Z")).toBe(0);
    expect(utcMicros("2026-01-05T02:33:20Z")).toBe(1_767_580_400_000_000);
    expect(utcMicros("2026-01-05T02:33:20.4Z")).toBe(1_767_580_400_400_000);
    expect(utcMicros("2026-01-05T02:33:20.4610009Z")).toBe(1_767_580_400_461_000);
    expect(utcMicros("1969-12-31T23:59:59.5Z")).toBe(-500_000);
    expect(utcMicros("2024-02-29T00:00:00Z")).toBe(1_709_164_800_000_000);
    for (const text of [
      "", "not-a-time", "2026-01-05", "2026-01-05 02:33:20", "2026-01-05T02:33:20", "2026-01-05T02:33:20+00:00", "2026-01-05t02:33:20z",
      "2026-01-05T02:33:20.Z", "2026-01-05T02:33:20.46100001Z", " 2026-01-05T02:33:20Z", "2026-01-05T02:33:20Z\n", "0000-01-01T00:00:00Z",
      "2026-00-05T02:33:20Z", "2026-13-05T02:33:20Z", "2026-01-00T02:33:20Z", "2026-01-32T02:33:20Z", "2026-04-31T02:33:20Z",
      "2026-02-29T02:33:20Z", "2100-02-29T00:00:00Z", "2026-01-05T24:00:00Z", "2026-01-05T02:60:00Z", "2026-01-05T02:33:60Z",
      "٢٠٢٦-01-05T02:33:20Z",
    ]) {
      expect(utcMicros(text), JSON.stringify(text)).toBeNull();
    }
  });
});

describe("moreCodePointsThan", () => {
  it("counts code points, as a spread of the text does", () => {
    const texts = [
      "", "a", "abc", "abcd", "abcde",
      // Astral characters: two UTF-16 units each, one code point.
      "\u{1D4B3}", "\u{1D4B3}\u{1D4B3}\u{1D4B3}", "a\u{1D4B3}b\u{1D4B3}", "\u{1D4B3}\u{1D4B3}\u{1D4B3}\u{1D4B3}",
      // A lone surrogate is one code point, and a reversed pair is two.
      "ab\uD835", "\uDCB3\uD835cd", "\uD835\uD835\uD835\uD835",
    ];
    for (const text of texts) {
      for (const max of [0, 1, 2, 3, 4, 5, 8]) {
        expect(moreCodePointsThan(text, max), `${JSON.stringify(text)} over ${max}`).toBe([...text].length > max);
      }
    }
    // At the cap in code points and over it in UTF-16 is not over; one more code point is.
    expect(moreCodePointsThan("\u{1D4B3}".repeat(4), 4)).toBe(false);
    expect(moreCodePointsThan("\u{1D4B3}".repeat(5), 4)).toBe(true);
  });

  it("stops reading one code point past the cap, however long the text", async () => {
    const long = "x".repeat(1000);
    expect(await codePointsRead(long, () => expect(moreCodePointsThan(long, 10)).toBe(true))).toBe(11);
    // The same for astral characters, which the UTF-16 length cannot settle.
    const astral = "\u{1D4B3}".repeat(1000);
    expect(await codePointsRead(astral, () => expect(moreCodePointsThan(astral, 10)).toBe(true))).toBe(11);
    // A text within the cap in UTF-16 is not read at all, and one at the cap in code points is read to its end.
    const short = "x".repeat(10);
    expect(await codePointsRead(short, () => expect(moreCodePointsThan(short, 10)).toBe(false))).toBe(0);
    const atCap = "\u{1D4B3}".repeat(10);
    expect(await codePointsRead(atCap, () => expect(moreCodePointsThan(atCap, 10)).toBe(false))).toBe(10);
  });

  it("is measured by a count that sees every code point a spread takes", async () => {
    const text = "a\u{1D4B3}b";
    expect(await codePointsRead(text, () => [...text])).toBe(3);
  });
});

describe("the generated data", () => {
  it("is 5,000 rows of 40 columns with a utc and an unknown time column, the same every time", () => {
    expect(EVENT_COLUMNS.length).toBe(40);
    const rows = eventRows();
    expect(rows.length).toBe(5000);
    expect(rows.every((r) => r.length === 40)).toBe(true);
    expect(EVENT_COLUMNS.find((c) => c.name === "TimeCreated")).toMatchObject({ time_semantics: "utc", sql_type: "TIMESTAMP" });
    expect(EVENT_COLUMNS.find((c) => c.name === "LocalTime")).toMatchObject({ time_semantics: "unknown" });
    expect(eventRows()).toEqual(rows);
  });

  it("carries the hostile values", () => {
    const all = new Set(eventRows().flat());
    for (const value of Object.values(HOSTILE)) expect(all.has(value), value.slice(0, 30)).toBe(true);
    expect(HOSTILE.html).toBe("<img src=x onerror=alert(1)>");
    expect(HOSTILE.bidi).toContain("\u202E");
    expect(HOSTILE.joiner).toContain("\u200D");
    expect(HOSTILE.bell).toContain("\u0007");
    expect(HOSTILE.formula).toBe('=HYPERLINK("http://x")');
    expect(HOSTILE.long.length).toBe(5000);
  });

  it("the_mock_hostile_record_is_the_fixture_list", () => {
    // `oxl_fixtures::hostile_record_values()`, as `record_fixtures` writes it: the mock's copy is the engine's list, in
    // its order, not a hand copy that can drift from it.
    const engine = FIXTURES.hostile_record_values();
    expect(engine.length).toBeGreaterThan(0);
    expect([...HOSTILE_RECORD]).toEqual(engine);
  });

  it("has a Hayabusa-like relation", () => {
    expect(HAYABUSA_COLUMNS.map((c) => c.name)).toEqual(expect.arrayContaining(["Timestamp", "Level", "RuleTitle", "Details"]));
    expect(hayabusaRows().every((r) => r.length === HAYABUSA_COLUMNS.length)).toBe(true);
  });
});

describe("the grid commands", () => {
  async function open() {
    await mockCall("case_open", { path: "/cases/acme.case.duckdb" });
  }

  it("pages: display text for utc columns, raw text for the unknown one, the hostile text unchanged", async () => {
    await open();
    const page = await mockCall<GridPage>("grid_page", { ...q("grid"), state: state(), limit: 50, offset: 0, options: opts });
    expect(page.cells.length).toBe(50);
    expect(page.row_ids.length).toBe(50);
    expect(page.columns.length).toBe(40);
    expect(page.truncated).toBe(true);
    const t = page.columns.findIndex((c) => c.name === "TimeCreated");
    const l = page.columns.findIndex((c) => c.name === "LocalTime");
    expect(page.cells[0][t].display).toMatch(/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{7}$/);
    expect(page.cells[0][l].display).toBeNull();
    const shown = page.cells.flat().map((c) => c.text);
    expect(shown).toContain(HOSTILE.html);
  });

  it("filters by chips, search and hosts, sorts, and counts the same way", async () => {
    await open();
    const chip = {
      id: "c1", label: "EventId = 4624", enabled: true, origin: "cell" as const,
      filter: { column: "EventId", op: "eq" as const, value: "4624", case_sensitive: false },
    };
    const s = state({ chips: [chip], sort: [{ column: "EventId", descending: true }] });
    const counts = await mockCall<{ rows: number; total: number }>("grid_counts", { ...q("c"), state: s });
    expect(counts.total).toBe(EVENT_ROWS);
    expect(counts.rows).toBeGreaterThan(0);
    expect(counts.rows).toBeLessThan(EVENT_ROWS);
    const page = await mockCall<GridPage>("grid_page", { ...q("g"), state: s, limit: 10, offset: 0, options: opts });
    const idx = page.columns.findIndex((c) => c.name === "EventId");
    expect(page.cells.every((r) => r[idx].text === "4624")).toBe(true);
    const off = await mockCall<{ rows: number }>("grid_counts", { ...q("c"), state: state({ chips: [{ ...chip, enabled: false }] }) });
    expect(off.rows).toBe(EVENT_ROWS);
    const found = await mockCall<{ rows: number }>("grid_counts", {
      ...q("c"), state: state({ search: { text: "onerror=alert", regex: false, case_sensitive: false, mode: "filter" } }),
    });
    expect(found.rows).toBeGreaterThan(0);
    expect(found.rows).toBeLessThan(20);
  });

  it("groups, lists values and buckets a histogram", async () => {
    await open();
    const groups = await mockCall<Listing<GroupView>>("grid_groups", {
      ...q("grp"), state: state(), by: ["Channel"], parent: [], limit: 50, offset: 0, zone: "UTC",
    });
    expect(groups.items.reduce((n, g) => n + g.count, 0)).toBe(EVENT_ROWS);
    const values = await mockCall<Listing<ValueCount>>("grid_values", {
      ...q("v"), state: state(), column: "Channel", exceptChips: [], contains: null, order: "commonest", limit: 10, offset: 0,
    });
    expect(values.items[0].count).toBeGreaterThanOrEqual(values.items[1].count);
    const hist = await mockCall<Histogram>("grid_histogram", { ...q("h"), state: state(), column: null, maxBuckets: 60, zone: "UTC" });
    expect(hist.column).toBe("TimeCreated");
    expect(hist.buckets.reduce((n, b) => n + b.count, 0) + hist.untimed).toBe(EVENT_ROWS);
    expect(hist.buckets.length).toBeLessThanOrEqual(60);
  });

  it("reads one row in full with its provenance", async () => {
    await open();
    const view = await mockCall<{ detail: { row_id: number }; fields: unknown[]; provenance: { host: string | null } }>("row_view", {
      ...q("d"), rowId: 3, zone: "UTC",
    });
    expect(view.detail.row_id).toBe(3);
    expect(view.fields.length).toBe(40);
    const cell = await mockCall<{ text: string }>("cell_value", { ...q("d"), rowId: 1, column: "Message" });
    expect(cell.text.length).toBeGreaterThan(0);
  });
});

describe("queries", () => {
  it("a newer query on a slot supersedes the older; query_cancel interrupts by id", async () => {
    setMockLatency(5);
    await mockCall("case_open", { path: "/cases/acme.case.duckdb" });
    const call = (queryId: string) => mockCall("grid_counts", { slot: "counts", queryId, state: state() });
    const first = rejection(call("a"));
    const second = call("b");
    expect(await first).toMatchObject({ code: "superseded" });
    await expect(second).resolves.toBeTruthy();
    const third = rejection(call("c"));
    await mockCall("query_cancel", { queryIds: ["c"] });
    expect(await third).toMatchObject({ code: "interrupted" });
  });
});

describe("writes", () => {
  it("emit case-changed with a rising generation, and a job for a load, in the app's order", async () => {
    const seen: string[] = [];
    const changed: { kinds: string[]; generation: number }[] = [];
    mockOn("case-changed", (p) => {
      changed.push(p);
      seen.push(`changed ${p.kinds.join(",")}`);
    });
    mockOn("job-started", (p) => seen.push(`start ${p.kind}`));
    mockOn("job-finished", (p) => seen.push(`end ${p.kind} ${p.ok}`));
    await mockCall("case_open", { path: "/cases/acme.case.duckdb" });
    const saved = await mockCall<{ id: number; name: string }>("view_save", {
      name: "Logons", kind: "view", pattern: "mock_*",
      doc: { chips: [], search: { text: "", regex: false, case_sensitive: false, mode: "filter" }, hosts: [], group_by: [], sort: [], layout: null, colour_rules: [] },
    });
    expect(saved.name).toBe("Logons");
    await mockCall("load_run", { path: "/runs/run-1" });
    expect(seen).toEqual(["changed views", "start load_run", "end load_run true", "changed sources"]);
    const gens = changed.map((c) => c.generation);
    expect(gens).toEqual([...gens].sort((x, y) => x - y));
    expect(new Set(gens).size).toBe(gens.length);
  });

  it("answers no_case to a write before a case is open, announcing no job", async () => {
    const seen: string[] = [];
    mockOn("job-started", (p) => seen.push(p.kind));
    expect(await rejection(mockCall("load_run", { path: "/runs/run-1" }))).toMatchObject({ code: "no_case" });
    expect(await rejection(mockCall("load_file", { path: "/f.csv" }))).toMatchObject({ code: "no_case" });
    expect(await rejection(mockCall("view_delete", { id: 1 }))).toMatchObject({ code: "no_case" });
    expect(seen).toEqual([]);
  });

  it("removes a source as the app does: a preview, refused over annotations until confirmed, then gone", async () => {
    const seen: string[] = [];
    mockOn("case-changed", (p) => seen.push(`changed ${p.kinds.join(",")}`));
    mockOn("job-started", (p) => seen.push(`start ${p.kind}`));
    mockOn("job-finished", (p) => seen.push(`end ${p.kind} ${p.ok}`));
    await mockCall("case_open", { path: "/cases/acme.case.duckdb" });
    const preview = await mockCall<RemovalPreview>("source_removal_preview", { ...q("rp"), id: 2 });
    expect(preview.datasets).toEqual(["mock_events", "mock_hayabusa"]);
    expect(preview.path).toBe("/fixture/run-20260104000000-dddd");
    expect(preview.annotations.orphaned_marks).toBeGreaterThan(0);

    expect(await rejection(mockCall("source_remove", { id: 2, confirmOrphans: false }))).toMatchObject({ code: "refused" });
    expect(seen).toEqual(["start source_remove", "end source_remove false"]);
    const report = await mockCall<RemoveReport>("source_remove", { id: 2, confirmOrphans: true });
    expect(report).toEqual(preview.annotations);
    expect(seen.slice(2)).toEqual(["start source_remove", "end source_remove true", "changed sources"]);

    const s = await mockCall<CaseSummary>("case_summary", q("s"));
    expect(s.relations.map((r) => r.name)).not.toContain("mock_events");
    expect(s.sources.find((x) => x.id === 2)?.removed).toBe(true);
    expect(await rejection(mockCall("grid_page", { ...q("g"), state: state(), limit: 5, offset: 0, options: opts }))).toMatchObject({ code: "not_found" });
    expect(await rejection(mockCall("source_remove", { id: 2, confirmOrphans: true }))).toMatchObject({ code: "refused" });
    expect(await rejection(mockCall("source_removal_preview", { ...q("rp"), id: 2 }))).toMatchObject({ code: "refused" });
    expect(await rejection(mockCall("source_removal_preview", { ...q("rp"), id: 9 }))).toMatchObject({ code: "not_found" });
  });

  it("checks slots and query ids as the app does: a slot may be long, a query id may not", async () => {
    await mockCall("case_open", { path: "/cases/acme.case.duckdb" });
    const long = `tab:dataset:${"a".repeat(300)}:counts`;
    await expect(mockCall("case_summary", { slot: long, queryId: "q1" })).resolves.toBeTruthy();
    expect(await rejection(mockCall("case_summary", { slot: "a".repeat(1025), queryId: "q1" }))).toMatchObject({ code: "invalid" });
    expect(await rejection(mockCall("case_summary", { slot: "a b", queryId: "q1" }))).toMatchObject({ code: "invalid" });
    expect(await rejection(mockCall("case_summary", { slot: "s", queryId: "q".repeat(65) }))).toMatchObject({ code: "invalid" });
  });

  it("rejects a second write that arrives while one runs with busy", async () => {
    setMockLatency(5);
    await mockCall("case_open", { path: "/cases/acme.case.duckdb" });
    const running = mockCall("load_run", { path: "/runs/run-1" });
    expect(await rejection(mockCall("load_run", { path: "/runs/run-2" }))).toMatchObject({ code: "busy" });
    await running;
  });
});

// Arguments for every command, of its contract's shape: the compiler holds the table to `CommandArgs` and to every
// command, so a new command without a sample fails `npm run build`.
const noEntryEdit = { title: null, description: null, time: null, tactic: null, technique_ids: null };
const SAMPLES: { [C in Command]: CommandArgs[C] } = {
  case_new: { path: "/cases/new.duckdb", name: "WS01 triage" },
  case_open: { path: "/cases/acme.case.duckdb" },
  case_close: {},
  case_summary: q("s"),
  load_run: { path: "/runs/run-1" },
  load_file: { path: "/f.csv" },
  load_trace: { path: "/out/trace/WS01-1" },
  source_removal_preview: { ...q("rp"), id: 1 },
  source_remove: { id: 1, confirmOrphans: true },
  columns: { ...q("c"), relation: "mock_events" },
  sessions: q("s"),
  host_zones: q("z"),
  zone_names: {},
  ioc_guess: { value: "203.0.113.7" },
  tactics: {},
  display_zone_set: { zone: "UTC" },
  column_declare: { relation: "mock_events", column: "LocalTime", sqlType: "TIMESTAMP", semantics: "utc" },
  primary_time_set: { relation: "mock_events", column: "TimeCreated" },
  grid_page: { ...q("g"), state: state(), limit: 5, offset: 0, options: opts },
  grid_counts: { ...q("g"), state: state() },
  grid_groups: { ...q("g"), state: state(), by: ["Channel"], parent: [], limit: 5, offset: 0, zone: "UTC" },
  grid_histogram: { ...q("g"), state: state(), column: null, maxBuckets: 10, zone: "UTC" },
  grid_values: { ...q("g"), state: state(), column: "Channel", exceptChips: [], contains: null, order: "commonest", limit: 5, offset: 0 },
  grid_empty_columns: { ...q("g"), state: state() },
  grid_matches: { ...q("g"), state: state(), from: null, backward: false, limit: 5 },
  grid_match_count: { ...q("g"), state: state() },
  grid_row_offset: { ...q("g"), state: state(), rowId: 3 },
  grid_row_ids: { ...q("g"), state: state(), ranges: [[0, 2]] },
  grid_row_positions: { ...q("g"), state: state(), ids: [1, 2] },
  grid_export: { ...q("e"), state: state(), path: "/out/events.csv", zoneTimes: null },
  date_range_chip: { ...q("d"), relation: "mock_events", column: "TimeCreated", from: "2026-01-05", to: null, zone: "UTC" },
  zone_to_utc: { ...q("u"), text: "2026-01-05 02:15:00", zone: "UTC", end: false },
  default_colour_rules: { ...q("r"), relation: "mock_hayabusa" },
  row_view: { ...q("r"), rowId: 3, zone: "UTC" },
  cell_value: { ...q("r"), rowId: 3, column: "Message" },
  around_totals: { ...q("r"), rowId: 3, windows: [60] },
  // The row is `recordTrace`'s.
  source_records: { ...q("r"), rowId: 0, limit: 5, offset: 0 },
  merged_page: { ...q("m"), source: { marked: { marks: ["suspicious"] } }, limit: 5, offset: 0, zone: "UTC" },
  views_list: { ...q("v"), relation: null, limit: 5, offset: 0 },
  views_matching: { ...q("v"), limit: 5, offset: 0 },
  view_save: {
    name: "Logons", kind: "view", pattern: "mock_*",
    doc: { chips: [], search: state().search, hosts: [], group_by: [], sort: [], layout: null, colour_rules: [] },
  },
  view_delete: { id: 1 },
  view_apply: { ...q("v"), id: 1, relation: "mock_events" },
  view_export: { ...q("v"), id: 1, path: "/out/view.oxlview.json" },
  view_import: { path: "/in/view.oxlview.json" },
  mark_set: { rows: [3, 4] },
  mark_clear: { rows: [5] },
  tag_add: { rows: [3], tag: "triage" },
  tag_remove: { rows: [5], tag: "seen" },
  tags_list: { ...q("t"), limit: 10, offset: 0 },
  note_add: { rowId: 3, text: HOSTILE.html },
  note_delete: { id: 1 },
  notes_list: { ...q("n"), rowId: 5, limit: 10, offset: 0 },
  entries_list: { ...q("tl"), query: { status: [], host: null, tactic: null, text: null, row: null, order: null }, limit: 50, offset: 0 },
  entry_get: { ...q("e"), id: 2 },
  entry_new: { edit: { ...noEntryEdit, title: "Lateral movement" } },
  entry_edit: { id: 3, edit: { ...noEntryEdit, time: { set: "2026-01-05T03:00:00Z" } } },
  entry_status: { id: 1, status: "draft" },
  entry_delete: { id: 3 },
  rows_promote: { rows: [3] },
  rows_attach: { entryId: 3, rows: [4] },
  evidence_detach: { entryId: 1, rowId: 7 },
  evidence_list: { ...q("ev"), entryId: 1, limit: 10, offset: 0 },
  records_list: { ...q("rl"), query: { kind: "host" }, limit: 10, offset: 0 },
  record_get: { ...q("rg"), kind: "ioc", id: 1 },
  record_upsert: { spec: { kind: "host", id: null, name: "SRV02", role: "", note: "" } },
  record_delete: { kind: "ioc", id: 2 },
  record_merge: { kind: "host", fromId: 2, intoId: 1 },
  record_status: { kind: "account", id: 2, status: "reviewed" },
  record_link: { entryId: 3, kind: "ioc", recordId: 1 },
  record_unlink: { entryId: 1, kind: "account", recordId: 1 },
  record_entries: { ...q("re"), kind: "host", id: 1, limit: 10, offset: 0 },
  entry_candidates: { ...q("cand"), entryId: 1, limit: 100, after: null },
  ioc_sightings: { ...q("sightings"), id: 1 },
  ioc_type_counts: q("types"),
  logon_summary: { ...q("logons"), id: 1 },
  history_list: { ...q("h"), targetKind: "entry", targetId: "1", limit: 10, offset: 0 },
  export_timeline: { ...q("x"), path: "/out/timeline.csv" },
  export_workbook: { ...q("x"), path: "/out/record.xlsx" },
  export_report: { ...q("x"), path: "/out/record.md" },
  host_cards: { ...q("overview:cards"), zone: "UTC" },
  coverage: { ...q("overview:coverage"), zone: "UTC" },
  attention: { ...q("overview:attention"), zone: "UTC" },
  find_run: { ...q("find:t1"), request: FIND, zone: "UTC" },
  find_row_ids: { ...q("find:ids"), request: FIND, cap: 10_000 },
  stack: { ...q("stack"), state: state({ relation: "evtxtriage_events" }), by: ["Channel"], order: "rarest", limit: 50, offset: 0, zone: "UTC" },
  stack_sql: { ...q("stack:sql"), state: state({ relation: "evtxtriage_events" }), by: ["Channel"], order: "rarest" },
  stack_open_chips: {
    ...q("stack:open"), state: state({ relation: "evtxtriage_events" }), by: ["Channel"], key: FIXTURES.stack_channel().rows[1].key,
  },
  stack_export: { ...q("x"), state: state({ relation: "evtxtriage_events" }), by: ["Channel"], order: "rarest", path: "/out/stack.csv" },
  sql_run: { ...q("sql"), sql: "SELECT 1", params: {}, limit: 100, offset: 0, timeLimitSeconds: null },
  sql_check: { ...q("sql:check"), sql: "SELECT 1" },
  sql_export: { ...q("x"), sql: "SELECT 1", params: {}, path: "/out/query.csv" },
  schema_describe: q("sql:schema"),
  notebook_list: q("notebook"),
  notebook_add: { title: "Logons", sql: "SELECT [n]", description: "" },
  notebook_edit: { id: 1, title: "Logons by host", sql: null, description: null },
  notebook_move: { id: 2, position: 0 },
  notebook_remove: { id: 1 },
  notebook_import: { path: "/in/notebook.json" },
  notebook_export: { ...q("notebook:export"), path: "/out/queries.oxlnotebook.json" },
  settings_get: {},
  settings_update: {
    settings: {
      version: 1, theme: "dark", font_size: 12, left_pane: "open", right_pane: "open", histogram: true,
      analyst: "analyst01", recent: [], layouts: {}, colour_rules: {},
      processing: { binary: null, config: null, profile: null, output_by_case: {} },
    },
  },
  recent_clear: {},
  recent_remove: { path: "/cases/acme.case.duckdb" },
  processing_check_binary: { path: "/tools/TriageSuite" },
  processing_found_binary: {},
  processing_check_config: { binary: "/tools/TriageSuite", config: "/tools/triage.toml", profile: null },
  processing_open: { kind: "process_logs", id: 1 },
  processing_create_config_from_example: { path: "/tools/new-triage.toml" },
  processing_state: {},
  processing_add: { paths: ["/captures/Collection-WS01.zip"] },
  processing_set_options: {
    id: 1,
    options: { profile: null, start: null, end: null, only: [], skip: [], skip_hashes: false, jobs: null, heavy_jobs: null },
  },
  processing_set_output: { parent: "/cases/processed" },
  processing_run_queue: {},
  processing_cancel: { id: 1 },
  processing_retry: { id: 1, failedOnly: false },
  processing_remove: { id: 1 },
  processing_log_tail: { id: 1 },
  processing_quit_confirmed: {},
  tools_status: { binary: "/tools/TriageSuite" },
  tools_install: { binary: "/tools/TriageSuite", from: null },
  tools_update_rules: { binary: "/tools/TriageSuite", from: null },
  query_cancel: { queryIds: ["nothing"] },
  review_queue: { ...q("review"), kind: null, agent: null, limit: 50, offset: 0 },
  review_counts: q("review:counts"),
  review_accept: { item: { kind: "batch", id: "1" }, editedAfter: null },
  review_reject: { item: { kind: "proposal", id: "2" } },
  proposal_show: { ...q("review:proposal"), id: 1 },
  batch_rows: { ...q("review:batch"), id: 1, limit: 10, offset: 0 },
  activity_list: { limit: 500 },
  bridge_status: {},
};

describe("the case record", () => {
  async function open() {
    await mockCall("case_open", { path: "/cases/acme.case.duckdb" });
  }

  /**
   * The processing queue's commands act on item 1 of a case whose binary and output folder are set: the item is added,
   * and moved where the command takes it (running, with a folder, for `processing_open`; cancelled for a retry; queued
   * for a cancel).
   */
  async function prepareProcessing(cmd: Command) {
    if (!cmd.startsWith("processing_") || cmd.startsWith("processing_check") || cmd === "processing_create_config_from_example") return;
    const { settings } = await mockCall<{ settings: Settings }>("settings_get");
    await mockCall("settings_update", { settings: { ...settings, processing: { ...settings.processing, binary: "/tools/TriageSuite" } } });
    await mockCall("processing_set_output", { parent: "/cases/processed" });
    if (cmd === "processing_add" || cmd === "processing_set_output" || cmd === "processing_state") return;
    await mockCall("processing_add", { paths: ["/captures/Collection-WS01.zip"] });
    if (cmd === "processing_open" || cmd === "processing_retry") {
      await mockCall("processing_run_queue", {});
      advanceMockProcessing(2); // validated, then preflight made its folder
      if (cmd === "processing_retry") await mockCall("processing_cancel", { id: 1 });
      advanceMockProcessing(1);
    }
    if (cmd === "processing_cancel") advanceMockProcessing(1); // validated: queued
  }

  /** A fresh mock with the case open and a binary set, and the output folder when `output`. */
  async function freshProcessingCase(output: boolean) {
    resetMock();
    setMockLatency(0);
    await open();
    const { settings } = await mockCall<{ settings: Settings }>("settings_get");
    await mockCall("settings_update", { settings: { ...settings, processing: { ...settings.processing, binary: "/tools/TriageSuite" } } });
    if (output) await mockCall("processing_set_output", { parent: "/cases/processed" });
  }

  it("processing_quit_drops_queued_and_validating_items_and_the_worker_stops", async () => {
    // As Rust's `quit_confirmed`: queued and validating items are discarded, the busy one cancelled, nothing new starts.
    await freshProcessingCase(true);
    await mockCall("processing_add", { paths: ["/captures/A.zip", "/captures/B.zip"] });
    await mockCall("processing_run_queue", {});
    advanceMockProcessing(1); // both queued, A in preflight
    await mockCall("processing_add", { paths: ["/captures/C.zip"] }); // validating
    await mockCall("processing_quit_confirmed", {});
    let q = await mockCall<QueueView>("processing_state", {});
    expect(q.items.map((i) => `${i.name}:${i.state.kind}`)).toEqual(["A.zip:preflight"]);
    advanceMockProcessing(3);
    q = await mockCall<QueueView>("processing_state", {});
    expect(q.items.map((i) => `${i.name}:${i.state.kind}`)).toEqual(["A.zip:cancelled"]);
    expect(q.running).toBe(false);
    await mockCall("processing_add", { paths: ["/captures/D.zip"] });
    await mockCall("processing_run_queue", {});
    advanceMockProcessing(3);
    q = await mockCall<QueueView>("processing_state", {});
    expect(q.items.map((i) => `${i.name}:${i.state.kind}`)).toEqual(["A.zip:cancelled", "D.zip:queued"]);
    expect(q.running).toBe(false);
  });

  it("processing_run_queue_without_an_output_folder_blocks_at_preflight", async () => {
    // As Rust: the queue starts, and preflight blocks the item with its finding; no folder is made.
    await freshProcessingCase(false);
    await mockCall("processing_add", { paths: ["/captures/A.zip"] });
    await expect(mockCall("processing_run_queue", {})).resolves.toBeNull();
    advanceMockProcessing(2);
    const q = await mockCall<QueueView>("processing_state", {});
    expect(q.items[0].state).toEqual({ kind: "blocked", findings: ["choose an output folder for this case"] });
    expect(q.items[0].item_dir).toBeNull();
  });

  /** Gives the mock a relation of traces; its first row's id. */
  async function recordTrace(): Promise<number> {
    setMockRecorded([...FIXTURES.overview_relations(), traceRelation()]);
    const args = { ...q("g"), state: state({ relation: "trace_sessions" }), limit: 1, offset: 0, options: opts };
    return (await mockCall<GridPage>("grid_page", args)).row_ids[0];
  }

  it("mock_answers_every_api_call", async () => {
    expect(Object.keys(SAMPLES).sort()).toEqual([...COMMANDS].sort());
    for (const cmd of COMMANDS) {
      // Each command on a freshly opened case, so no answer depends on another's write.
      resetMock();
      setMockLatency(0);
      setMockFindDelay(0);
      await open();
      await prepareProcessing(cmd);
      const sample = cmd === "source_records" ? { ...SAMPLES[cmd], rowId: await recordTrace() } : SAMPLES[cmd];
      const answer = await mockCall(cmd, sample as Record<string, unknown>).then(
        (value) => ({ ok: true as const, value }),
        (error: unknown) => ({ ok: false as const, error }),
      );
      expect(answer, cmd).toMatchObject({ ok: true });
    }
  });

  it("holds an agent entry, an undated entry, records of every kind and the hostile record values", async () => {
    await open();
    const entries = await mockCall<Listing<Entry>>("entries_list", SAMPLES.entries_list);
    const agent = entries.items.find((e) => e.agent_added);
    expect(agent).toMatchObject({ status: "unreviewed", created_by: expect.stringMatching(/^agent:/) });
    const undated = entries.items.filter((e) => e.needs_time);
    expect(undated.length).toBeGreaterThan(0);
    // The engine's order: dated by time, the undated last.
    expect(entries.items.slice(-undated.length).every((e) => e.needs_time && e.time === null)).toBe(true);
    const texts: string[] = entries.items.flatMap((e) => [e.title, e.description]);
    for (const kind of ["host", "account", "ioc"] as const) {
      const query = kind === "ioc" ? { kind, ioc_type: null, tool: null, text: null } : { kind };
      const listed = await mockCall<Listing<CaseRecord>>("records_list", { ...q("rl"), query, limit: 50, offset: 0 });
      expect(listed.items.length, kind).toBeGreaterThan(0);
      expect(listed.items.every((r) => r.kind === kind)).toBe(true);
      for (const r of listed.items) texts.push(...Object.values(r).filter((v): v is string => typeof v === "string"));
    }
    for (const value of HOSTILE_RECORD) expect(texts, value.slice(0, 30)).toContain(value);
    const evidence = await mockCall<Listing<Evidence>>("evidence_list", SAMPLES.evidence_list);
    expect(evidence.items.length).toBeGreaterThan(0);
    // Paged as the engine pages it: a page of one past the first row holds the second, or nothing.
    const all = evidence.items.map((e) => e.row_id);
    const second = await mockCall<Listing<Evidence>>("evidence_list", { ...SAMPLES.evidence_list, limit: 1, offset: 1 });
    expect(second.items.map((e) => e.row_id)).toEqual(all.slice(1, 2));
    expect(second.truncated).toBe(all.length > 2);
    const first = await mockCall<Listing<Evidence>>("evidence_list", { ...SAMPLES.evidence_list, limit: 1, offset: 0 });
    expect(first.truncated).toBe(all.length > 1);
  });

  it("M makes an entry and marks the row, emitting case-changed; refusals are the engine's codes", async () => {
    const changed: string[][] = [];
    mockOn("case-changed", (p) => changed.push(p.kinds));
    await open();
    const [outcome] = await mockCall<PromoteOutcome[]>("rows_promote", { rows: [3] });
    expect(outcome).toMatchObject({ row_id: 3, created: true });
    const entry = await mockCall<Entry>("entry_get", { ...q("e"), id: outcome.entry_id });
    expect(entry).toMatchObject({ evidence_rows: 1, time_source: "row", needs_time: false });
    const page = await mockCall<GridPage>("grid_page", { ...q("g"), state: state(), limit: 5, offset: 0, options: opts });
    expect(page.marks[page.row_ids.indexOf(3)]).toBe("malicious");
    expect(changed).toEqual([["entries", "marks", "records"]]);
    expect(await rejection(mockCall("entry_get", { ...q("e"), id: 999 }))).toMatchObject({ code: "not_found" });
    // The undated entry cannot be reviewed until it has a time.
    expect(await rejection(mockCall("entry_status", { id: 4, status: "reviewed" }))).toMatchObject({ code: "refused" });
  });

  it("pages_an_entrys_candidates_by_key_as_the_engine_does", async () => {
    // The mock reads no row for a candidate: it replays the engine's own pages of the recorded entry `mixed`
    // (`entry_candidates.json`, read from `oxl_fixtures::candidate_pages_run` by `record_fixtures`). The sequence below is
    // the engine's: accounts before IOCs, the IOC types in S4's order, each by its ASCII-folded bytes (`bob` before
    // `Zed`, `http://x…` before `HTTP://Y…`, `198.51.100.10` before `198.51.100.2`), a record that several rows name in
    // other spellings (`acme\zed`, `BOB`, `http://y.acme.local/b`, the log's path in another case, the SHA1 in lower
    // case) once, as the first row spells it.
    await open();
    const read = (limit: number, after: CandidateKey | null, entryId = 1) =>
      mockCall<Listing<Candidate>>("entry_candidates", { ...q("cand"), entryId, limit, after });
    const key = (c: Candidate) => [c.kind, c.ioc_type, c.value, c.domain];
    const expected = [
      ["account", null, "Alice", null],
      ["account", null, "bob", null],
      ["account", null, "Zed", null],
      ["account", null, "Zed", "ACME"],
      ["ioc", "ip", "198.51.100.10", null],
      ["ioc", "ip", "198.51.100.2", null],
      ["ioc", "ip", "203.0.113.44", null],
      ["ioc", "ip", "203.0.113.9", null],
      ["ioc", "url", "http://x.acme.local/a", null],
      ["ioc", "url", "HTTP://Y.acme.local/b", null],
      ["ioc", "url", "https://files.acme.local/tool.zip", null],
      ["ioc", "sha1", "ab".repeat(20), null],
      ["ioc", "sha256", "cd".repeat(32), null],
      ["ioc", "file_path", "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx", null],
    ];
    const all = await read(100, null);
    expect(all.items.map(key)).toEqual(expected);
    expect(all.truncated).toBe(false);
    // A page at a time, as the window reads: each after the last candidate of the page before, its key sent back as it
    // came. The same sequence, each once, `truncated` on every page but the last: 5, 5 and 4, then 7 and 7 (a last page
    // that is full).
    const lengths: Record<number, number[]> = {};
    for (const size of [5, 7]) {
      const paged: unknown[][] = [];
      lengths[size] = [];
      let after: CandidateKey | null = null;
      for (;;) {
        const got = await read(size, after);
        paged.push(...got.items.map(key));
        lengths[size].push(got.items.length);
        expect(got.truncated, `size ${size}`).toBe(paged.length < expected.length);
        if (!got.truncated) break;
        const last = got.items[got.items.length - 1];
        after = { kind: last.kind, ioc_type: last.ioc_type, value: last.value, domain: last.domain };
      }
      expect(paged, `size ${size}`).toEqual(expected);
    }
    expect(lengths).toEqual({ 5: [5, 5, 4], 7: [7, 7] });
    // What the engine was offered and left out: the recorded evidence holds each of these, and no candidate above is
    // read from it, but the address in parentheses after a line break (`203.0.113.44`).
    const held = FIXTURES.entry_candidates().find((e) => e.name === "mixed")!.evidence.flatMap((e) => e.cells.map(([, text]) => text));
    for (const text of [
      "WS01\n (203.0.113.44)", "WS01 (999.999.999.999)", "198.51.100.07", "WS01 (198.51.100.1", "Mail.Acme.local", "http://?x",
      "ftp://acme.local:65536/x", "ACME\\-", "-", "Target: -", "g".repeat(64), "ab".repeat(19) + "a",
    ]) {
      expect(held, text).toContain(text);
    }
    // A page the recorder did not ask, and a key spelled otherwise than the window sends it, are refused, not worked out.
    expect(await rejection(read(3, null))).toMatchObject({ code: "invalid" });
    expect(await rejection(read(5, { kind: "account", ioc_type: null, value: "ZED", domain: null }))).toMatchObject({ code: "invalid" });
    expect(await rejection(read(100, null, 999))).toMatchObject({ code: "not_found" });
  });

  it("a_replayed_candidate_names_the_mocks_own_record", async () => {
    // The recorded case has no record, so every `existing_id` is recorded null; the mock names its own records.
    await open();
    const offers = async () =>
      (await mockCall<Listing<Candidate>>("entry_candidates", { ...q("cand"), entryId: 1, limit: 100, after: null })).items;
    const named = async () => (await offers()).filter((c) => c.existing_id !== null).map((c) => [c.value, c.domain, c.existing_id]);
    expect(FIXTURES.entry_candidates().flatMap((e) => e.pages.flatMap((p) => p.page.items)).every((c) => c.existing_id === null)).toBe(true);
    expect(await named()).toEqual([]);
    // What the panel's "Create and link" makes for a candidate is then that candidate's record, whatever its case; an
    // account with no domain also stands for the same name in a domain.
    const ip = await mockCall<CaseRecord>("record_upsert", {
      spec: { kind: "ioc", id: null, ioc_type: "ip", value: "203.0.113.9", tool: null, attack_ids: [], note: "" },
    });
    const zed = await mockCall<CaseRecord>("record_upsert", {
      spec: { kind: "account", id: null, name: "ZED", domain: null, sid: null, description: "", privilege: "unknown", note: "" },
    });
    expect(await named()).toEqual([["Zed", null, zed.id], ["Zed", "ACME", zed.id], ["203.0.113.9", null, ip.id]]);
    await mockCall("record_delete", { kind: "ioc", id: ip.id });
    expect(await named()).toEqual([["Zed", null, zed.id], ["Zed", "ACME", zed.id]]);
  });

  it("an export is a job, and ioc_sightings is a cancellable read", async () => {
    setMockLatency(5);
    await open();
    const jobs: string[] = [];
    mockOn("job-started", (p) => jobs.push(`start ${p.kind} ${p.label}`));
    mockOn("job-finished", (p) => jobs.push(`end ${p.kind} ${p.ok}`));
    await mockCall("export_report", SAMPLES.export_report);
    expect(jobs).toEqual(["start export record.md", "end export true"]);
    const sweep = rejection(mockCall("ioc_sightings", { slot: "sightings", queryId: "s1", id: 1 }));
    await mockCall("query_cancel", { queryIds: ["s1"] });
    expect(await sweep).toMatchObject({ code: "interrupted" });
  });
});

describe("the record order", () => {
  it("orders hosts seen by the count, then the names as the sheet shows them, as the engine does", async () => {
    resetMock();
    await mockCall("case_open", { path: "/cases/acme.case.duckdb" });
    const host = async (name: string) =>
      (await mockCall<CaseRecord>("record_upsert", { spec: { kind: "host", id: null, name, role: "", note: "" } })).id;
    const ioc = async (value: string) =>
      (await mockCall<CaseRecord>("record_upsert", { spec: { kind: "ioc", id: null, ioc_type: "file_name", value, tool: null, attack_ids: [], note: "" } })).id;
    const quote = await host('A"');
    const hash = await host("A#");
    const b = await host("B");
    const two = await ioc("seen-1.exe");
    const oneHash = await ioc("seen-2.exe");
    const none = await ioc("seen-3.exe");
    const oneQuote = await ioc("seen-4.exe");
    for (const [id, hosts] of [[two, [b, quote]], [oneHash, [hash]], [oneQuote, [quote]]] as const) {
      const e = await mockCall<Entry>("entry_new", { edit: { title: "seen", description: null, time: null, tactic: null, technique_ids: null } });
      await mockCall("record_link", { entryId: e.id, kind: "ioc", recordId: id });
      for (const h of hosts) await mockCall("record_link", { entryId: e.id, kind: "host", recordId: h });
    }
    const ids = async (descending: boolean) =>
      (await mockCall<Listing<CaseRecord>>("records_list", {
        ...q("r"), query: { kind: "ioc", ioc_type: null, tool: null, text: "seen-", order: { by: "hosts_seen", descending } }, limit: 10, offset: 0,
      })).items.map((r) => r.id);
    expect(await ids(false)).toEqual([none, oneQuote, oneHash, two]);
    expect(await ids(true)).toEqual([two, oneHash, oneQuote, none]);
  });

  it("compares the hosts seen count as a number, however many digits it has", () => {
    const hosts = (count: number) => Array.from({ length: count }, () => "H");
    // As text of a fixed width of six, 1,000,000 sorts before 999,999.
    expect(hostsSeenOrder(hosts(999_999), hosts(1_000_000))).toBeLessThan(0);
    expect(hostsSeenOrder(hosts(1_000_000), hosts(999_999))).toBeGreaterThan(0);
  });
});

describe("the step 4 commands", () => {
  async function open() {
    await mockCall("case_open", { path: "/cases/acme.case.duckdb" });
  }

  it("flags the cells whose whole text contains a highlight term, ASCII case ignored, and refuses past the cap", async () => {
    await open();
    const page = await mockCall<GridPage>("grid_page", {
      ...q("g"), state: state({ highlight: ["ws01"] }), limit: 50, offset: 0, options: opts,
    });
    const host = page.columns.findIndex((c) => c.name === "_triage_host");
    const hosts = page.cells.map((row) => row[host]);
    expect(hosts.some((c) => c.text === "WS01" && c.hl)).toBe(true);
    expect(hosts.filter((c) => c.text === "SRV01").every((c) => !c.hl)).toBe(true);
    // No term, no flag.
    const plain = await mockCall<GridPage>("grid_page", { ...q("g"), state: state(), limit: 50, offset: 0, options: opts });
    expect(plain.cells.flat().some((c) => c.hl)).toBe(false);
    // A cut cell is flagged too: the 5,000-character value, by a term from its end.
    const all = await mockCall<GridPage>("grid_page", {
      ...q("g"), state: state({ highlight: [HOSTILE.long.slice(-10)] }), limit: EVENT_ROWS, offset: 0, options: opts,
    });
    const cut = all.cells.flat().filter((c) => c.clipped);
    expect(cut.length).toBeGreaterThan(0);
    expect(cut.every((c) => c.hl)).toBe(true);
    const many = Array.from({ length: MAX_HIGHLIGHTS + 1 }, (_, i) => `term${i}`);
    expect(
      await rejection(mockCall("grid_page", { ...q("g"), state: state({ highlight: many }), limit: 5, offset: 0, options: opts })),
    ).toMatchObject({ code: "invalid" });
  });

  it("find_run sends find-progress per relation, then the whole find", async () => {
    await open();
    const progress: FindProgress[] = [];
    mockOn("find-progress", (p) => progress.push(p));
    const result = await mockCall<FindResult>("find_run", { ...q("find:t1", "f1"), request: FIND, zone: "UTC" });
    expect(result.cancelled).toBe(false);
    expect(progress.map((p) => p.relation)).toEqual(result.searched);
    // n of N on every event, N the recorded total.
    expect(result.total).toBe(result.searched.length);
    expect(progress.map((p) => [p.searched, p.total])).toEqual(result.searched.map((_, i) => [i + 1, result.total]));
    expect(progress.every((p) => p.queryId === "f1")).toBe(true);
    for (const p of progress) expect(p.hits).toEqual(result.hits.filter((h) => h.relation === p.relation));
  });

  it("a find cancelled mid-stream stops after the relation it is on and says so", async () => {
    setMockFindDelay(5);
    await open();
    const progress: FindProgress[] = [];
    mockOn("find-progress", (p) => {
      progress.push(p);
      if (progress.length === 1) void mockCall("query_cancel", { queryIds: ["f1"] });
    });
    const result = await mockCall<FindResult>("find_run", { ...q("find:t1", "f1"), request: FIND, zone: "UTC" });
    expect(result.cancelled).toBe(true);
    expect(result.searched).toEqual([progress[0].relation]);
    expect([progress[0].searched, result.total]).toEqual([1, FIXTURES.find_run_ip().total]);
    expect(progress).toHaveLength(1);
    expect(FIXTURES.find_run_ip().searched.length).toBeGreaterThan(1);
    // A newer find on the slot supersedes one in flight the same way: the older stops, the newer runs whole.
    progress.length = 0;
    const older = mockCall<FindResult>("find_run", { ...q("find:t1", "f2"), request: FIND, zone: "UTC" });
    const newer = mockCall<FindResult>("find_run", { ...q("find:t1", "f3"), request: FIND, zone: "UTC" });
    expect((await older).cancelled).toBe(true);
    expect((await newer).cancelled).toBe(false);
  });

  it("a find that outlives its case stops: no progress once another case is open, and no answer", async () => {
    setMockFindDelay(5);
    await open();
    const progress: FindProgress[] = [];
    mockOn("find-progress", (p) => progress.push(p));
    const old = rejection(mockCall<FindResult>("find_run", { ...q("find:t1", "fa"), request: FIND, zone: "UTC" }));
    await mockCall("case_open", { path: "/cases/other.case.duckdb" });
    expect(await old).toMatchObject({ code: "no_case" });
    expect(progress).toHaveLength(0);
    // The new case's find on the same slot runs whole.
    const fresh = await mockCall<FindResult>("find_run", { ...q("find:t1", "fb"), request: FIND, zone: "UTC" });
    expect(fresh.cancelled).toBe(false);
    expect(progress.every((p) => p.queryId === "fb")).toBe(true);
  });

  it("a SQL or stack export is a job from before its read: cancelled during the read, it still finishes, failed", async () => {
    setMockLatency(5);
    await open();
    const jobs: string[] = [];
    mockOn("job-started", (p) => jobs.push(`start ${p.kind} ${p.label}`));
    mockOn("job-finished", (p) => jobs.push(`end ${p.kind} ${p.ok}`));
    const sql = rejection(mockCall("sql_export", { ...SAMPLES.sql_export, queryId: "x1" }));
    expect(jobs).toEqual(["start export query.csv"]);
    await mockCall("query_cancel", { queryIds: ["x1"] });
    expect(await sql).toMatchObject({ code: "interrupted" });
    const stacked = rejection(mockCall("stack_export", { ...SAMPLES.stack_export, queryId: "x2" }));
    await mockCall("query_cancel", { queryIds: ["x2"] });
    expect(await stacked).toMatchObject({ code: "interrupted" });
    expect(jobs).toEqual(["start export query.csv", "end export false", "start export stack.csv", "end export false"]);
    // A finished one: started, then finished well.
    jobs.length = 0;
    await mockCall("sql_export", SAMPLES.sql_export);
    expect(jobs).toEqual(["start export query.csv", "end export true"]);
    // The notebook's export is a plain read (ruling R-11a): no job at all.
    jobs.length = 0;
    await mockCall("notebook_export", SAMPLES.notebook_export);
    expect(jobs).toEqual([]);
  });

  it("sql_check names the engine's recorded placeholders, and approximates only an unrecorded text (R-15b)", async () => {
    await open();
    const check = (sql: string) => mockCall<SqlCheck>("sql_check", { ...q("sql:check"), sql });
    // Recorded: the engine left out the comment's and the quoted identifier's brackets, which the approximation keeps.
    const recorded = FIXTURES.sql_check_answers().find((c) => c.sql.startsWith("-- [ignored]"))!;
    expect((await check(recorded.sql)).params).toEqual(["host"]);
    // Unrecorded: the approximation's names, each once, in the order first seen.
    expect((await check("SELECT [b], '[a]', [b] FROM t")).params).toEqual(["b", "a"]);
    // The notebook takes the same: a query added in the mock with an unrecorded text still names its placeholders.
    const id = await mockCall<number>("notebook_add", { title: "Window", sql: "SELECT [from_x], [to_x]", description: "" });
    const added = (await mockCall<NotebookQuery[]>("notebook_list", q("notebook"))).find((x) => x.id === id)!;
    expect(added.params).toEqual(["from_x", "to_x"]);
  });

  it("notebook_import replays the engine's recorded import of a file of the same name, and refuses any other", async () => {
    await open();
    const list = () => mockCall<NotebookQuery[]>("notebook_list", q("notebook"));
    const before = (await list()).filter((x) => x.set === "case").length;
    // A recorded report: the engine's, with the queries it added (their text and params as the engine stored them).
    const mixed = FIXTURES.notebook_import_answers().find((r) => r.file === "notebook.json")!;
    expect(await mockCall("notebook_import", { path: "C:\\in\\notebook.json" })).toEqual(mixed.report);
    const added = (await list()).filter((x) => x.set === "case").slice(before);
    expect(added.map((x) => [x.title, x.sql, x.params])).toEqual(mixed.added.map((x) => [x.title, x.sql, x.params]));
    // A recorded refusal, in the engine's words; nothing added.
    const large = FIXTURES.notebook_import_answers().find((r) => r.file === "too_large.json")!;
    expect(await rejection(mockCall("notebook_import", { path: "/in/too_large.json" }))).toEqual(large.error);
    // A file the recorder did not import is refused, saying so: the mock checks no notebook file itself.
    expect(await rejection(mockCall("notebook_import", { path: "/in/other.json" }))).toMatchObject({ code: "invalid", message: expect.stringContaining("no recorded import of other.json") });
    expect((await list()).filter((x) => x.set === "case")).toHaveLength(before + mixed.added.length);
  });

  it("sql_check refuses a text over the cap unscanned, as the engine did, naming no placeholder", async () => {
    await open();
    const recorded = FIXTURES.sql_check_too_long();
    const check = (sql: string) => mockCall<SqlCheck>("sql_check", { ...q("sql:check"), sql });
    // One character over, with placeholders the approximation would name: the engine's refusal, and none.
    const over = `SELECT [host], [n] ${" ".repeat(recorded.max)}`;
    expect(await check(over)).toEqual(recorded.check);
    expect(recorded.check.params).toEqual([]);
    // Counted in characters: astral ones count once, so a text at the cap in characters (over it in UTF-16) is scanned.
    const atCap = `SELECT [host] ${"\u{1D4B3}".repeat(recorded.max - "SELECT [host] ".length)}`;
    expect([...atCap].length).toBe(recorded.max);
    expect((await check(atCap)).params).toEqual(["host"]);
    // The notebook takes the same: a query over the cap names no placeholder.
    const id = await mockCall<number>("notebook_add", { title: "Long", sql: over, description: "" });
    const added = (await mockCall<NotebookQuery[]>("notebook_list", q("notebook"))).find((x) => x.id === id)!;
    expect(added.params).toEqual([]);
  });

  it("sql_check refuses a text ten times the cap the same way, reading no further than one character past the cap", async () => {
    await open();
    const recorded = FIXTURES.sql_check_too_long();
    const huge = `SELECT [host], [n] ${" ".repeat(recorded.max * 10)}`;
    let check: SqlCheck | undefined;
    const read = await codePointsRead(huge, async () => {
      check = await mockCall<SqlCheck>("sql_check", { ...q("sql:check"), sql: huge });
    });
    expect(check).toEqual(recorded.check);
    expect(read).toBe(recorded.max + 1);
    // The notebook takes the same: no placeholder, and no more read.
    let id = 0;
    const readByAdd = await codePointsRead(huge, async () => {
      id = await mockCall<number>("notebook_add", { title: "Huge", sql: huge, description: "" });
    });
    const added = (await mockCall<NotebookQuery[]>("notebook_list", q("notebook"))).find((x) => x.id === id)!;
    expect(added.params).toEqual([]);
    expect(readByAdd).toBe(recorded.max + 1);
  });

  it("notebook writes emit case-changed with notebook, and the agent's query is labelled", async () => {
    await open();
    const changed: string[][] = [];
    mockOn("case-changed", (p) => changed.push(p.kinds));
    const list = async () => (await mockCall<NotebookQuery[]>("notebook_list", q("notebook"))).filter((x) => x.set === "case");
    expect((await list()).map((x) => [x.title, x.agent])).toEqual([["Logons by host", false], ["Sysmon network connections", true]]);
    const id = await mockCall<number>("notebook_add", { title: "Ports", sql: "SELECT '[port]', [port]", description: "" });
    await mockCall("notebook_move", { id, position: 0 });
    await mockCall("notebook_edit", { id, title: "Ports seen", sql: null, description: null });
    await mockCall("notebook_remove", { id: 1 });
    const now = await list();
    expect(now.map((x) => x.title)).toEqual(["Ports seen", "Sysmon network connections"]);
    expect(now[0].params).toEqual(["port"]);
    expect(changed).toEqual([["notebook"], ["notebook"], ["notebook"], ["notebook"]]);
    // The export is a read: it changes nothing and says so to no one.
    expect(await mockCall<number>("notebook_export", { ...q("notebook:export"), path: "/out/q.json" })).toBe(2);
    expect(changed).toHaveLength(4);
    expect(await rejection(mockCall("notebook_remove", { id: 1 }))).toMatchObject({ code: "not_found" });
  });

  it("opens a case of the recorded summary's format, 7, which holds review data", async () => {
    expect(FIXTURES.case_summary().format).toBe(7);
    expect((await mockCall<CaseSummary>("case_open", { path: "/cases/acme.case.duckdb" })).format).toBe(7);
    expect((await mockCall<CaseSummary>("case_summary", q("summary"))).format).toBe(7);
  });
});

describe("the review queue", () => {
  // The mock replays the engine's recording of `oxl_fixtures::agent_case` (`review_queue.json`): these show it replays
  // it faithfully, not that the engine is right, which is `cargo test`'s.
  const recorded = FIXTURES.review_queue();
  async function open() {
    resetMock();
    setMockLatency(0);
    await mockCall("case_open", { path: "/cases/acme.case.duckdb" });
  }
  const queue = (over: Partial<CommandArgs["review_queue"]> = {}) =>
    mockCall<Listing<ReviewItem>>("review_queue", { ...q("review"), kind: null, agent: null, limit: 50, offset: 0, ...over });
  const counts = () => mockCall<ReviewCounts>("review_counts", q("review:counts"));
  const batchRows = (limit = 50, offset = 0) => mockCall<Listing<number>>("batch_rows", { ...q("review:batch"), id: 1, limit, offset });

  it("lists the recorded queue, filtered and paged, with its counts", async () => {
    await open();
    expect(await queue()).toEqual(recorded.queue);
    expect(await counts()).toEqual(recorded.counts);
    expect((await queue({ kind: "proposal" })).items.map((i) => i.item.id)).toEqual(["1", "2"]);
    for (const agent of ["claude", "agent:claude"]) expect((await queue({ agent })).items, agent).toHaveLength(5);
    expect((await queue({ agent: "other" })).items).toEqual([]);
    const page = await queue({ limit: 2, offset: 2 });
    expect([page.items.map((i) => i.item.kind), page.truncated]).toEqual([["batch", "proposal"], true]);
    expect(await mockCall<Proposal>("proposal_show", { ...q("p"), id: 2 })).toEqual(recorded.proposals[1]);
    expect(await rejection(mockCall("proposal_show", { ...q("p"), id: 9 }))).toMatchObject({ code: "not_found" });
  });

  it("names a batch's rows as rows the mock has, in a merged list too", async () => {
    await open();
    const rows = await batchRows();
    expect(rows.items).toHaveLength(3);
    expect([...rows.items].sort((a, b) => a - b)).toEqual(rows.items);
    expect(await batchRows(2, 1)).toEqual({ items: rows.items.slice(1, 3), truncated: false });
    const merged = await mockCall<Listing<MergedView>>("merged_page", {
      ...q("m"), source: { batch: { id: 1 } }, limit: 50, offset: 0, zone: "UTC",
    });
    expect(merged.items.map((v) => v.row.row_id).sort((a, b) => a - b)).toEqual(rows.items);
    // The rows the engine marked: WS01's Sysmon rows.
    expect(merged.items.every((v) => v.row.relation === "evtxtriage_events" && v.row.host === "WS01")).toBe(true);
  });

  it("decides an item as the engine did, emitting what a decision touches, and refuses deciding it again", async () => {
    await open();
    const changed: string[][] = [];
    mockOn("case-changed", (p) => changed.push(p.kinds));
    const batch = { kind: "batch" as const, id: "1" };
    expect(await mockCall<ReviewItem>("review_reject", { item: batch })).toEqual(
      recorded.rejected.find((d) => d.item.kind === "batch")!.answer,
    );
    expect(changed).toEqual([["entries", "marks", "records", "review"]]);
    expect((await batchRows()).items).toEqual([]);
    expect(await counts()).toMatchObject({ batches: 0, total: 4 });
    expect((await queue()).items.map((i) => i.item.kind)).not.toContain("batch");

    const again = recorded.rejected.find((d) => d.item.kind === "batch")!.again;
    expect(await rejection(mockCall("review_accept", { item: batch, editedAfter: null }))).toEqual(again.accept);
    expect(await rejection(mockCall("review_reject", { item: batch }))).toEqual(again.reject);
    expect(changed).toHaveLength(1);

    expect(await rejection(mockCall("review_accept", { item: { kind: "entry", id: "E-9" }, editedAfter: null }))).toMatchObject({
      code: "not_found",
    });
  });

  it("accepts with edited values as the engine's recording of Accept and edit answers", async () => {
    await open();
    const changed: string[][] = [];
    mockOn("case-changed", (p) => changed.push(p.kinds));
    const { values, items } = recorded.edited;
    const of = (kind: string, id: string) => items.find((e) => e.item.kind === kind && e.item.id === id)!;
    // An entry, a record, a batch and a link_add proposal take no values: the engine's refusals, nothing written.
    for (const [kind, id] of [["entry", "E-2"], ["record", "I-1"], ["batch", "1"], ["proposal", "2"]] as const) {
      const refusal = of(kind, id).refusal!;
      expect(refusal.code).toBe("invalid");
      expect(await rejection(mockCall("review_accept", { item: { kind, id }, editedAfter: values }))).toEqual(refusal);
    }
    expect(changed).toEqual([]);
    expect(await counts()).toMatchObject({ total: 5 });
    // The same items accept without values.
    expect((await mockCall<ReviewItem>("review_accept", { item: { kind: "proposal", id: "2" }, editedAfter: null })).state).toBe(
      "accepted",
    );

    // The entry_edit proposal: the engine's edited-accept answer, its proposal keeping the agent's words.
    const proposal = { kind: "proposal" as const, id: "1" };
    const decision = of("proposal", "1").decision!;
    expect(await mockCall<ReviewItem>("review_accept", { item: proposal, editedAfter: values })).toEqual(decision.answer);
    expect(await mockCall<Proposal>("proposal_show", { ...q("p"), id: 1 })).toEqual(decision.proposal);
    expect(changed).toHaveLength(2);
    expect(await rejection(mockCall("review_accept", { item: proposal, editedAfter: values }))).toEqual(decision.again.accept);
    // An entry with values is refused for its values whatever its state, as the engine refuses it.
    await mockCall("review_accept", { item: { kind: "entry", id: "E-2" }, editedAfter: null });
    expect(await rejection(mockCall("review_accept", { item: { kind: "entry", id: "E-2" }, editedAfter: values }))).toEqual(
      of("entry", "E-2").refusal,
    );
  });
});

describe("the mock's Mark actions (the spec's table, for an analyst)", () => {
  const markOf = async (row: number) =>
    (await mockCall<RowView>("row_view", { queryId: "t", slot: "t", rowId: row, zone: "UTC" })).detail;
  const set = (rows: number[], kind?: "suspicious" | "malicious") =>
    mockCall<{ row_id: number; done: boolean; reason: string | null }[]>("mark_set", kind ? { rows, kind } : { rows });
  const clear = (rows: number[]) => mockCall<{ row_id: number; done: boolean; reason: string | null }[]>("mark_clear", { rows });
  // Row 3 is unmarked, row 5 Suspicious, row 7 evidence on an analyst's entry and row 12 on an agent's.
  const open = () => mockCall<CaseSummary>("case_open", { path: "/cases/acme.case.duckdb" });

  it("x_stores_a_flag_that_reads_malicious_flagged_and_replaces_suspicious", async () => {
    await open();
    expect(await set([3, 5], "malicious")).toEqual([
      { row_id: 3, done: true, reason: null }, { row_id: 5, done: true, reason: null },
    ]);
    for (const row of [3, 5]) expect(await markOf(row)).toMatchObject({ mark: "malicious_flagged", stored_mark: "malicious" });
    // Already my own flag: no change and nothing to say, as the engine (another analyst's flag is named: below).
    expect(await set([3], "malicious")).toEqual([{ row_id: 3, done: true, reason: null }]);
    // My own Suspicious mark asked again: the same quiet no-op.
    await set([4]);
    expect(await set([4])).toEqual([{ row_id: 4, done: true, reason: null }]);
    // An analyst's flag outranks an agent's entry.
    expect(await set([12], "malicious")).toEqual([{ row_id: 12, done: true, reason: null }]);
    expect((await markOf(12)).mark).toBe("malicious_flagged");
    const counts = (await mockCall<CaseSummary>("case_summary", q("s"))).mark_counts;
    expect(counts.malicious_flagged).toBe(3);
    await mockCall("case_close");
  });

  it("x_on_evidence_stores_the_flag_underneath_and_u_removes_it_leaving_the_row_malicious", async () => {
    await open();
    expect(await set([7], "malicious")).toEqual([{ row_id: 7, done: true, reason: null }]);
    expect(await markOf(7)).toMatchObject({ mark: "malicious", stored_mark: "malicious" });
    const [out] = await clear([7]);
    expect(out).toMatchObject({ row_id: 7, done: true });
    expect(out.reason).toMatch(/still Malicious/);
    expect(await markOf(7)).toMatchObject({ mark: "malicious", stored_mark: null });
    // Nothing stored under evidence: U is refused, naming the entry.
    expect(await clear([7])).toEqual([{ row_id: 7, done: false, reason: expect.stringMatching(/entry E-\d+; detach it there/) }]);
    await mockCall("case_close");
  });

  it("s_downgrades_the_analysts_own_flag_and_leaves_another_analysts", async () => {
    await open();
    await set([3], "malicious");
    expect(await set([3])).toEqual([{ row_id: 3, done: true, reason: null }]);
    expect(await markOf(3)).toMatchObject({ mark: "suspicious", stored_mark: "suspicious" });
    // Another analyst's flag: unchanged, naming who flagged it.
    await mockCall("settings_update", { settings: { ...(await mockCall<{ settings: object }>("settings_get")).settings, analyst: "bob" } });
    await set([4], "malicious");
    await mockCall("settings_update", { settings: { ...(await mockCall<{ settings: object }>("settings_get")).settings, analyst: "carol" } });
    const [out] = await set([4]);
    expect(out.done).toBe(true);
    expect(out.reason).toBe("already marked Malicious by analyst:bob");
    expect((await markOf(4)).mark).toBe("malicious_flagged");
    // S on analyst evidence is refused, as before.
    expect(await set([7])).toEqual([{ row_id: 7, done: false, reason: expect.stringMatching(/evidence on entry E-\d+; detach it there/) }]);
    await mockCall("case_close");
  });

  it("evidence_attributes_the_mark_to_its_entry_and_the_flag_to_its_holder", async () => {
    // Codex review: as `ox.row_state` has it, a row that is evidence reads `marked_by` from the entry, while the flag
    // stored under it keeps its own holder in `stored_by`.
    await open();
    await mockCall("settings_update", { settings: { ...(await mockCall<{ settings: object }>("settings_get")).settings, analyst: "alice" } });
    await set([3], "malicious");
    await mockCall("settings_update", { settings: { ...(await mockCall<{ settings: object }>("settings_get")).settings, analyst: "bob" } });
    await mockCall<PromoteOutcome[]>("rows_promote", { rows: [3] });
    expect(await markOf(3)).toMatchObject({
      mark: "malicious", marked_by: "analyst:bob", stored_mark: "malicious", stored_by: "analyst:alice",
    });
    await mockCall("case_close");
  });

  it("u_clears_either_stored_mark", async () => {
    await open();
    await set([3], "malicious");
    expect(await clear([3, 5])).toEqual([{ row_id: 3, done: true, reason: null }, { row_id: 5, done: true, reason: null }]);
    expect((await markOf(3)).mark).toBeNull();
    expect((await markOf(5)).mark).toBeNull();
    await mockCall("case_close");
  });
});
