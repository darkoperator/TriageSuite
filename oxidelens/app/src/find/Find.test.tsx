// Find everywhere (screen 04's left half): the Find tab, F on a grid cell, and the highlight every grid draws. Against
// the mock backend through the real `api.ts`, with the whole shell mounted, so a tab the Find tab opens is the shell's.
// A test that needs to hold the stream back answers `find_run` itself and sends `find-progress` by hand, keyed by the
// query id the screen sent.
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { FindCommon } from "../contract/generated/FindCommon";
import type { FindHit } from "../contract/generated/FindHit";
import type { FindRequest } from "../contract/generated/FindRequest";
import type { FindResult } from "../contract/generated/FindResult";
import type { GridState } from "../contract/generated/GridState";
import type { MergedListing } from "../contract/generated/MergedListing";
import type { MergedSource } from "../contract/generated/MergedSource";
import type { MergedView } from "../contract/generated/MergedView";
import { MAX_ACTION_ROWS } from "../contract/generated/limits";
import { mockCall } from "../mock/backend";
import Shell from "../shell/Shell";
import { callsOf, emitEvent, overrideCommand } from "../test/backend";
import { findRanged, findRowIdsIp, findRunIp, zoneToUtc } from "../test/fixtures";
import { leftOutNote } from "./notes";

vi.mock("../grid/measure", () => ({ measureText: vi.fn(() => 50) }));
vi.mock("../dialogs", () => ({ pickNewCasePath: vi.fn(), pickCaseFile: vi.fn(), pickRunFolder: vi.fn(), pickCsvFile: vi.fn() }));

// jsdom has no layout: every element is 1200 x 440, and scrollTop is kept per element so a grid can scroll.
const scrollTops = new WeakMap<Element, number>();
beforeEach(() => {
  localStorage.clear();
  Object.defineProperty(HTMLElement.prototype, "offsetHeight", { configurable: true, get: () => 440 });
  Object.defineProperty(HTMLElement.prototype, "offsetWidth", { configurable: true, get: () => 1200 });
  Object.defineProperty(HTMLElement.prototype, "scrollTop", {
    configurable: true,
    get() {
      return scrollTops.get(this) ?? 0;
    },
    set(v: number) {
      scrollTops.set(this, v);
      queueMicrotask(() => (this as HTMLElement).dispatchEvent(new Event("scroll")));
    },
  });
});
afterEach(() => vi.restoreAllMocks());

const gridCss = readFileSync("src/grid/grid.css", "utf8");
const IP = "203.0.113.7";

// ---- helpers ------------------------------------------------------------------------------------------------------------
const dataRows = () => screen.queryAllByRole("row").filter((r) => r.getAttribute("data-row-index") !== null);
const rowOf = (i: number) => dataRows().find((r) => r.getAttribute("data-row-index") === String(i))!;
const header = (name: string) => {
  const h = screen.getAllByRole("columnheader").find((el) => el.querySelector(".col-name")?.textContent === name);
  if (!h) throw new Error(`no header ${name}`);
  return h;
};
const cellOf = (row: HTMLElement, name: string) => {
  const at = Number(header(name).getAttribute("aria-colindex"));
  const c = within(row).getAllByRole("gridcell").find((el) => Number(el.getAttribute("aria-colindex")) === at);
  if (!c) throw new Error(`no cell ${name}`);
  return c;
};
const lastGridState = (): GridState => (callsOf("grid_page").at(-1)!.args as { state: GridState }).state;
const settle = () => act(() => new Promise((r) => setTimeout(r, 30)));

async function openCase() {
  const user = userEvent.setup();
  render(<Shell />);
  await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
  await screen.findByRole("tab", { name: "Overview" });
  return user;
}

/** The shell with `relation`'s grid showing rows. */
async function openGrid(user: ReturnType<typeof userEvent.setup>, relation = "mock_events") {
  const left = screen.getByRole("complementary", { name: "Case" });
  await user.click(within(left).getByRole("button", { name: new RegExp(`^${relation}`) }));
  await screen.findByRole("tab", { name: new RegExp(relation), selected: true });
  await waitFor(() => expect(dataRows().length).toBeGreaterThan(10));
  await waitFor(() => expect(cellOf(rowOf(0), "SourceIp").textContent).not.toBe(""));
}

const findPanel = () => screen.getByRole("tabpanel", { name: /^Find/ });
const results = () => within(findPanel()).getByRole("table", { name: "Find results" });
/** The results' lines as "relation column host hits" (the header left out). */
const resultLines = () =>
  within(results())
    .queryAllByRole("row")
    .slice(1)
    .map((r) => within(r).getAllByRole("cell").slice(0, 4).map((c) => c.textContent).join(" "));
const footer = () => within(findPanel()).getByRole("status", { name: "Find progress" });

/** Opens an empty Find tab from the top bar and searches `value` (`mode` picked first). */
async function find(user: ReturnType<typeof userEvent.setup>, value: string, mode: "exact" | "contains" | "/24" = "exact") {
  await user.click(screen.getByRole("button", { name: "Find…" }));
  await screen.findByRole("tab", { name: "Find", selected: true });
  const input = within(findPanel()).getByRole("textbox", { name: "Find value" });
  await waitFor(() => expect(input).toHaveFocus()); // focus moves with the analyst into the new tab
  await user.type(input, value);
  if (mode !== "exact") await user.click(within(findPanel()).getByRole("button", { name: mode }));
  await user.click(within(findPanel()).getByRole("button", { name: "Find" }));
}

/** `find_run` held: each call's query id, request and a way to answer it. Progress is sent by hand. */
function holdFind() {
  const runs: Array<{ queryId: string; request: FindRequest; answer(r: FindResult): void; fail(e: unknown): void }> = [];
  overrideCommand("find_run", (args) => {
    const a = args as { queryId: string; request: FindRequest };
    return new Promise((resolve, reject) => runs.push({ queryId: a.queryId, request: a.request, answer: resolve, fail: reject }));
  });
  return runs;
}

const progress = (queryId: string, relation: string, hits: FindHit[], searched: number, total = 4) =>
  act(async () => {
    emitEvent("find-progress", { queryId, relation, hits, common: null, searched, total });
  });

const whole = findRunIp();
const hitsOf = (relation: string) => whole.hits.filter((h) => h.relation === relation);

// ---- tests ----------------------------------------------------------------------------------------------------------------
describe("find everywhere", () => {
  it("results_arrive_per_dataset", async () => {
    const user = await openCase();
    const runs = holdFind();
    await find(user, IP);
    await waitFor(() => expect(runs).toHaveLength(1));
    expect(runs[0].request).toEqual({ value: IP, mode: "exact", hosts: [], from: null, to: null, relations: [], break_down: [] });
    expect(screen.getByRole("tab", { name: `Find: ${IP}`, selected: true })).toBeInTheDocument();
    const id = runs[0].queryId;

    await progress(id, "evtxtriage_events", hitsOf("evtxtriage_events"), 1);
    expect(resultLines()).toEqual(["evtxtriage_events RemoteHost WS01 3"]);
    // The hit's times are the engine's `_shown` text, as given.
    expect(within(results()).getByText("2026-01-05 02:13:58.204000")).toBeInTheDocument();
    expect(footer()).toHaveTextContent("searching 1 of 4");
    expect(within(footer()).getByRole("button", { name: "Cancel" })).toBeInTheDocument();

    await progress(id, "ext_hayabusa_csv_timeline", hitsOf("ext_hayabusa_csv_timeline"), 2);
    expect(resultLines()).toEqual(["evtxtriage_events RemoteHost WS01 3", "ext_hayabusa_csv_timeline Details WS01 1"]);
    expect(footer()).toHaveTextContent("searching 2 of 4");
    await progress(id, "petriage_timeline", [], 3);
    expect(resultLines()).toHaveLength(2);
    expect(footer()).toHaveTextContent("searching 3 of 4");

    await act(async () => runs[0].answer(whole));
    await waitFor(() => expect(footer()).toHaveTextContent("4 hits in 2 datasets"));
    expect(within(footer()).queryByRole("button", { name: "Cancel" })).toBeNull();
  });

  it("cancel_keeps_what_arrived_and_says_stopped", async () => {
    const user = await openCase();
    const runs = holdFind();
    await find(user, IP);
    await waitFor(() => expect(runs).toHaveLength(1));
    const id = runs[0].queryId;
    await progress(id, "evtxtriage_events", hitsOf("evtxtriage_events"), 1);

    await user.click(within(footer()).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(callsOf("query_cancel").map((c) => (c.args as { queryIds: string[] }).queryIds)).toContainEqual([id]));
    // The engine stops after the relation it is on and answers what it found, cancelled.
    await act(async () =>
      runs[0].answer({
        hits: hitsOf("evtxtriage_events"), common: [], searched: ["evtxtriage_events"], no_hit: [], hosts_not_seen: [], total: 4, cancelled: true,
      }),
    );
    await waitFor(() => expect(footer()).toHaveTextContent("stopped after 1 of 4 datasets"));
    expect(resultLines()).toEqual(["evtxtriage_events RemoteHost WS01 3"]);
    expect(footer()).not.toHaveTextContent("searching");
  });

  it("a_new_search_drops_late_events_of_the_old_one", async () => {
    const user = await openCase();
    const runs = holdFind();
    await find(user, IP);
    await waitFor(() => expect(runs).toHaveLength(1));
    const old = runs[0].queryId;
    await progress(old, "evtxtriage_events", hitsOf("evtxtriage_events"), 1);

    const input = within(findPanel()).getByRole("textbox", { name: "Find value" });
    await user.clear(input);
    await user.type(input, "WS01");
    await user.click(within(findPanel()).getByRole("button", { name: "Find" }));
    await waitFor(() => expect(runs).toHaveLength(2));
    const now = runs[1].queryId;
    expect(now).not.toBe(old);
    // The old find is stopped, and its slot is the new one's, so the engine supersedes it too.
    expect(callsOf("query_cancel").map((c) => (c.args as { queryIds: string[] }).queryIds)).toContainEqual([old]);
    expect((callsOf("find_run")[1].args as { slot: string }).slot).toBe((callsOf("find_run")[0].args as { slot: string }).slot);
    expect(screen.getByRole("tab", { name: "Find: WS01", selected: true })).toBeInTheDocument();
    expect(resultLines()).toEqual([]); // the old find's lines are not the new one's

    // The old find's late progress and its late answer are never drawn.
    await progress(old, "ext_hayabusa_csv_timeline", hitsOf("ext_hayabusa_csv_timeline"), 2);
    await act(async () => runs[0].answer({ ...whole, cancelled: true }));
    await settle();
    expect(resultLines()).toEqual([]);
    expect(footer()).toHaveTextContent("searching");

    const mine: FindHit = { ...hitsOf("evtxtriage_events")[0], column: "Computer", count: 7 };
    await progress(now, "evtxtriage_events", [mine], 1);
    expect(resultLines()).toEqual(["evtxtriage_events Computer WS01 7"]);
    await act(async () => runs[1].answer({ ...whole, hits: [mine], no_hit: whole.searched.slice(1) }));
    await waitFor(() => expect(footer()).toHaveTextContent("7 hits in 1 dataset"));
    expect(resultLines()).toEqual(["evtxtriage_events Computer WS01 7"]);
  });

  it("no_hit_datasets_and_hosts_not_seen_are_listed", async () => {
    const user = await openCase();
    await find(user, IP, "contains");
    await waitFor(() => expect(footer()).toHaveTextContent("4 hits in 2 datasets"));
    expect((callsOf("find_run")[0].args as { request: FindRequest }).request.mode).toBe("contains");
    expect(footer()).toHaveTextContent("2 datasets searched with no hit");
    expect(footer()).toHaveTextContent("SRV01: not seen");
    expect(within(findPanel()).queryByRole("list", { name: "Datasets with no hit" })).toBeNull();
    await user.click(within(footer()).getByRole("button", { name: "list ▾" }));
    const list = within(findPanel()).getByRole("list", { name: "Datasets with no hit" });
    expect(within(list).getAllByRole("listitem").map((li) => li.textContent)).toEqual(["petriage_timeline", "retriage_timezoneinfo_system"]);

    // A find with no hit at all still says where it looked and which hosts it did not see.
    overrideCommand("find_run", () => ({ ...whole, hits: [], no_hit: [...whole.searched], hosts_not_seen: ["SRV01", "WS01"] }));
    const input = within(findPanel()).getByRole("textbox", { name: "Find value" });
    await user.clear(input);
    await user.type(input, "nothing-here");
    await user.click(within(findPanel()).getByRole("button", { name: "Find" }));
    await waitFor(() => expect(footer()).toHaveTextContent("No hit in 4 datasets searched"));
    expect(footer()).toHaveTextContent("SRV01, WS01: not seen");
    const none = within(findPanel()).getByRole("list", { name: "Datasets with no hit" }); // shown at once when nothing hit
    expect(within(none).getAllByRole("listitem")).toHaveLength(4);
  });

  it("f_on_a_cell_opens_find_for_its_value", async () => {
    const user = await openCase();
    await openGrid(user);

    // Keys are inactive while a text field has focus: F typed into the grid's search box is text.
    const search = screen.getByRole("searchbox", { name: "Search" });
    await user.click(search);
    await user.keyboard("f");
    expect(screen.queryByRole("tab", { name: /^Find/ })).toBeNull();
    // That "f" is a search the grid submits once typing stops, then re-reads its rows: wait for that read before taking
    // a cell, or a loaded run clicks a cell the re-read has replaced (the flake seen under check.sh).
    await waitFor(() => expect((callsOf("grid_page").at(-1)!.args as { state: GridState }).state.search.text).toBe("f"));
    await waitFor(() => expect(cellOf(rowOf(0), "SourceIp").textContent).not.toBe(""));
    const cell = cellOf(rowOf(0), "SourceIp");
    const value = cell.textContent!;

    await user.click(cell);
    await user.keyboard("f");
    const tab = await screen.findByRole("tab", { name: `Find: ${value}`, selected: true });
    expect(tab).toBeInTheDocument();
    await waitFor(() => expect(callsOf("find_run")).toHaveLength(1));
    expect((callsOf("find_run")[0].args as { request: FindRequest }).request).toEqual({ value, mode: "exact", hosts: [], from: null, to: null, relations: [], break_down: [] });
    expect(within(findPanel()).getByRole("textbox", { name: "Find value" })).toHaveValue(value);
    expect(within(findPanel()).getByRole("button", { name: "exact" })).toHaveAttribute("aria-pressed", "true");
    // The key strip names F on a grid.
    await user.click(screen.getByRole("tab", { name: /mock_events/ }));
    expect(screen.getByLabelText("Keys")).toHaveTextContent("F find everywhere");
  });

  it("subnet_on_a_non_ipv4_shows_the_reason", async () => {
    const user = await openCase();
    // The engine's refusal (query/find.rs `SUBNET_NEEDS`); the screen does not judge the value itself.
    overrideCommand("find_run", () => Promise.reject({ code: "invalid", message: "/24 needs an IPv4 address, such as 203.0.113.7" }));
    await find(user, "fe80::1", "/24");
    await waitFor(() => expect(within(findPanel()).getByRole("alert")).toHaveTextContent("/24 needs an IPv4 address, such as 203.0.113.7"));
    expect((callsOf("find_run")[0].args as { request: FindRequest }).request).toEqual({ value: "fe80::1", mode: "subnet24", hosts: [], from: null, to: null, relations: [], break_down: [] });
    expect(footer()).not.toHaveTextContent("searching");
    expect(within(findPanel()).queryByRole("button", { name: /^Mark all/ })).toBeNull();
  });

  it("mark_all_over_the_cap_shows_the_count", async () => {
    const user = await openCase();
    await find(user, IP);
    await waitFor(() => expect(footer()).toHaveTextContent("4 hits in 2 datasets"));
    overrideCommand("find_row_ids", () => Promise.reject({ code: "invalid", message: "mark all hits takes at most 10,000 rows; this find has 12,345." }));
    await user.click(within(findPanel()).getByRole("button", { name: "Mark all 4 suspicious" }));
    await waitFor(() => expect(within(findPanel()).getByRole("alert")).toHaveTextContent("mark all hits takes at most 10,000 rows; this find has 12,345."));
    const asked = callsOf("find_row_ids")[0].args as { request: FindRequest; cap: number };
    expect(asked.cap).toBe(MAX_ACTION_ROWS);
    expect(asked.request).toEqual({ value: IP, mode: "exact", hosts: [], from: null, to: null, relations: [], break_down: [] });
    expect(callsOf("mark_set")).toHaveLength(0);
    expect(screen.queryByRole("dialog")).toBeNull(); // no dialog either way

    // Under the cap: the rows the engine names are marked, with no dialog.
    overrideCommand("find_row_ids", () => findRowIdsIp());
    await user.click(within(findPanel()).getByRole("button", { name: "Mark all 4 suspicious" }));
    await waitFor(() => expect(callsOf("mark_set")).toHaveLength(1));
    expect((callsOf("mark_set")[0].args as { rows: number[] }).rows).toEqual(findRowIdsIp().ids);
    await waitFor(() => expect(within(findPanel()).getByRole("status", { name: "Find action" })).toHaveTextContent("4 rows marked suspicious"));
    expect(within(findPanel()).queryByRole("alert")).toBeNull();
  });

  it("mark_all_does_not_count_a_row_another_analyst_flagged_malicious", async () => {
    // Codex review: the engine leaves another analyst's Malicious flag as it is (done, with a reason naming them); Find
    // counts only the rows it changed and shows the reason.
    const user = await openCase();
    await find(user, IP);
    await waitFor(() => expect(footer()).toHaveTextContent("4 hits in 2 datasets"));
    const [kept, ...rest] = findRowIdsIp().ids;
    overrideCommand("mark_set", async () => [
      { row_id: kept, done: true, reason: "already marked Malicious by analyst:alice" },
      ...rest.map((row_id) => ({ row_id, done: true, reason: null })),
    ]);
    await user.click(within(findPanel()).getByRole("button", { name: "Mark all 4 suspicious" }));
    const note = within(findPanel()).getByRole("status", { name: "Find action" });
    await waitFor(() => expect(note).toHaveTextContent("3 rows marked suspicious"));
    expect(note).toHaveTextContent("already marked Malicious by analyst:alice");
    expect(within(findPanel()).queryByRole("alert")).toBeNull();
  });

  it("highlight_outlines_cells_and_clears_from_the_chip", async () => {
    const user = await openCase();
    await openGrid(user);
    const value = cellOf(rowOf(0), "SourceIp").textContent!;
    expect(document.querySelectorAll(".cell-hl")).toHaveLength(0);
    await user.click(cellOf(rowOf(0), "SourceIp"));
    await user.keyboard("f");
    await screen.findByRole("tab", { name: `Find: ${value}`, selected: true });
    const highlight = await within(findPanel()).findByRole("button", { name: "Highlight in every grid" });
    await user.click(highlight);
    const chip = screen.getByRole("status", { name: "Highlights" });
    expect(chip).toHaveTextContent("highlighting 1 value");

    // Back on the grid: the engine is asked to flag the value, and the cells it flags carry the outline.
    await user.click(screen.getByRole("tab", { name: /mock_events/ }));
    await waitFor(() => expect(lastGridState().highlight).toEqual([value]));
    await waitFor(() => expect(cellOf(rowOf(0), "SourceIp").querySelector(".cell-hl")).not.toBeNull());
    const flagged = [...document.querySelectorAll(".cell-hl")].map((el) => el.textContent);
    expect(flagged.length).toBeGreaterThan(0);
    expect(flagged.every((t) => t!.toLowerCase().includes(value.toLowerCase()))).toBe(true);
    // An accent outline, never a mark colour.
    const rule = gridCss.match(/\.cell-hl\s*\{[^}]*\}/)?.[0] ?? "";
    expect(rule).toMatch(/outline:[^;]*var\(--accent\)/);
    expect(rule).not.toMatch(/--suspicious|--malicious|--agent/);

    await user.click(within(chip).getByRole("button", { name: "Clear highlights" }));
    expect(screen.queryByRole("status", { name: "Highlights" })).toBeNull();
    await waitFor(() => expect(lastGridState().highlight).toEqual([]));
    await waitFor(() => expect(document.querySelectorAll(".cell-hl")).toHaveLength(0));
  });

  it("the_first_hits_say_which_rows_are_from_a_trace", async () => {
    overrideCommand("merged_page", async (args) => {
      const page = (await mockCall("merged_page", args)) as MergedListing<MergedView>;
      return { ...page, items: page.items.map((v, i) => (i === 0 ? { ...v, row: { ...v.row, relation: "trace_actions", derived: true } } : v)) };
    });
    const user = await openCase();
    await find(user, IP);
    await waitFor(() => expect(footer()).toHaveTextContent("4 hits in 2 datasets"));
    const preview = within(findPanel()).getByRole("table", { name: "All hits, time order" });
    await waitFor(() => expect(within(preview).getAllByRole("row").length).toBeGreaterThan(1));
    const [first, second] = within(preview).getAllByRole("row");
    expect(within(first).getByRole("cell", { name: "trace_actions from a trace" })).toBeInTheDocument();
    expect(within(second).queryByText("from a trace")).toBeNull();
  });

  it("open_all_hits_opens_a_merged_tab", async () => {
    const user = await openCase();
    await find(user, IP);
    await waitFor(() => expect(footer()).toHaveTextContent("4 hits in 2 datasets"));
    // The first hits of the merged list, under the actions.
    const preview = within(findPanel()).getByRole("table", { name: "All hits, time order" });
    await waitFor(() => expect(within(preview).getAllByRole("row").length).toBeGreaterThan(0));
    const asked = callsOf("merged_page").map((c) => c.args as { source: MergedSource; limit: number });
    expect(asked[0]).toMatchObject({ source: { find: { value: IP, mode: "exact", hosts: [], from: null, to: null, relations: [], break_down: [] } }, limit: 8 });

    const before = callsOf("merged_page").length;
    await user.click(within(findPanel()).getByRole("button", { name: "Open all hits as one time-ordered tab" }));
    const tab = await screen.findByRole("tab", { name: `All hits: ${IP}`, selected: true });
    expect(tab).toBeInTheDocument();
    await waitFor(() => expect(callsOf("merged_page").length).toBeGreaterThan(before));
    const opened = callsOf("merged_page").at(-1)!.args as { source: MergedSource; slot: string };
    expect(opened.source).toEqual({ find: { value: IP, mode: "exact", hosts: [], from: null, to: null, relations: [], break_down: [] } });
    expect(opened.slot).toMatch(/:merged:0$/);
  });

  it("rows_opens_exactly_the_chips_the_engine_gave_the_hit", async () => {
    const user = await openCase();
    await find(user, IP);
    await waitFor(() => expect(footer()).toHaveTextContent("4 hits in 2 datasets"));
    const hit = hitsOf("evtxtriage_events")[0];
    expect(hit.open.length).toBeGreaterThan(0);
    await user.click(within(results()).getByRole("button", { name: "rows of evtxtriage_events RemoteHost WS01" }));
    await screen.findByRole("tab", { name: /^evtxtriage_events · /, selected: true });
    await waitFor(() => expect(callsOf("grid_page").some((c) => (c.args as { state: GridState }).state.relation === "evtxtriage_events")).toBe(true));
    const state = callsOf("grid_page").map((c) => (c.args as { state: GridState }).state).find((st) => st.relation === "evtxtriage_events")!;
    // Applied exactly as given: no chip added, dropped or rebuilt, and no host scope of the screen's own.
    expect(state.chips).toEqual(hit.open);
    expect(state.hosts).toEqual([]);
  });

  // ---- the common note (found in more than 1,000,000 rows of a dataset) ----------------------------------------------------
  /** `evtxtriage_events` answered as a note: found in more than the cap's rows, its hit's chips as the note's. */
  const noteOn = (): FindCommon => ({ relation: "evtxtriage_events", rows_at_least: 1_000_000, open: hitsOf("evtxtriage_events")[0].open });
  const withNote = (): FindResult => ({
    ...whole, hits: whole.hits.filter((h) => h.relation !== "evtxtriage_events"), common: [noteOn()],
  });
  const NOTE = "Found in more than 1,000,000 rows of evtxtriage_events — narrow the search, open the rows, or break it down";
  const commonList = () => within(findPanel()).getByRole("list", { name: "Found in too many rows" });
  /** `find_run` answering the note, and, asked to break `evtxtriage_events` down, its hits alone. */
  const answerNoteThenHits = () =>
    overrideCommand("find_run", (args) => {
      const { request } = args as { request: FindRequest };
      if (request.break_down.length === 0) return withNote();
      return { hits: hitsOf("evtxtriage_events"), common: [], searched: ["evtxtriage_events"], no_hit: [], hosts_not_seen: [], total: 1, cancelled: false };
    });

  it("the note shows open rows and break down", async () => {
    const user = await openCase();
    overrideCommand("find_run", () => withNote());
    await find(user, IP);
    await waitFor(() => expect(commonList()).toHaveTextContent(NOTE));
    // Found, not a dataset with no hit; its rows are not counted as hits.
    expect(footer()).not.toHaveTextContent("evtxtriage_events");
    expect(footer()).toHaveTextContent("1 hit in 1 dataset");
    expect(footer()).toHaveTextContent("1 dataset found in too many rows");
    expect(resultLines()).toEqual(["ext_hayabusa_csv_timeline Details WS01 1"]);
    expect(within(commonList()).getByRole("button", { name: "Break down evtxtriage_events" })).toBeInTheDocument();
    await user.click(within(commonList()).getByRole("button", { name: "Open rows of evtxtriage_events" }));
    await screen.findByRole("tab", { name: /^evtxtriage_events · /, selected: true });
    await waitFor(() => expect(callsOf("grid_page").some((c) => (c.args as { state: GridState }).state.relation === "evtxtriage_events")).toBe(true));
    const state = callsOf("grid_page").map((c) => (c.args as { state: GridState }).state).find((st) => st.relation === "evtxtriage_events")!;
    // Applied exactly as the engine gave them, as a hit's rows are.
    expect(state.chips).toEqual(noteOn().open);
  });

  it("a common relation in progress is not listed as no hit", async () => {
    const user = await openCase();
    const runs = holdFind();
    await find(user, IP);
    await waitFor(() => expect(runs).toHaveLength(1));
    await act(async () => {
      emitEvent("find-progress", { queryId: runs[0].queryId, relation: "evtxtriage_events", hits: [], common: noteOn(), searched: 1, total: 4 });
    });
    expect(commonList()).toHaveTextContent(NOTE);
    await progress(runs[0].queryId, "petriage_timeline", [], 2);
    await act(async () => runs[0].answer({ ...withNote(), hits: [], no_hit: ["petriage_timeline"], searched: ["evtxtriage_events", "petriage_timeline"], total: 2 }));
    await waitFor(() => expect(footer()).toHaveTextContent("1 dataset searched with no hit"));
    await user.click(within(footer()).getByRole("button", { name: "list ▾" }));
    const none = within(findPanel()).getByRole("list", { name: "Datasets with no hit" });
    expect(within(none).getAllByRole("listitem").map((li) => li.textContent)).toEqual(["petriage_timeline"]);
    expect(footer()).not.toHaveTextContent("No hit");
  });

  it("break down replaces the note with hits", async () => {
    const user = await openCase();
    answerNoteThenHits();
    await find(user, IP);
    await waitFor(() => expect(commonList()).toHaveTextContent(NOTE));
    await user.click(within(commonList()).getByRole("button", { name: "Break down evtxtriage_events" }));
    await waitFor(() => expect(callsOf("find_run")).toHaveLength(2));
    // The same find (value, mode, hosts, time), for that dataset alone, broken down.
    expect((callsOf("find_run")[1].args as { request: FindRequest }).request).toEqual({
      value: IP, mode: "exact", hosts: [], from: null, to: null, relations: ["evtxtriage_events"], break_down: ["evtxtriage_events"],
    });
    await waitFor(() => expect(resultLines()).toEqual(["evtxtriage_events RemoteHost WS01 3", "ext_hayabusa_csv_timeline Details WS01 1"]));
    expect(within(findPanel()).queryByRole("list", { name: "Found in too many rows" })).toBeNull();
    expect(footer()).toHaveTextContent("4 hits in 2 datasets");
    // Mark all and All hits now include it: their find names it broken down.
    await user.click(within(findPanel()).getByRole("button", { name: "Mark all 4 suspicious" }));
    await waitFor(() => expect(callsOf("find_row_ids")).toHaveLength(1));
    expect((callsOf("find_row_ids")[0].args as { request: FindRequest }).request).toMatchObject({ relations: [], break_down: ["evtxtriage_events"] });
  });

  it("mark all lists left out relations", async () => {
    const user = await openCase();
    overrideCommand("find_run", () => withNote());
    overrideCommand("merged_page", () => ({ items: [], truncated: false, left_out: ["evtxtriage_events"] }));
    await find(user, IP);
    await waitFor(() => expect(commonList()).toHaveTextContent(NOTE));
    const line = "evtxtriage_events not included: found in more than 1,000,000 rows. Break it down to include it.";
    // The note is the engine's sentence (`find::left_out_note`), word for word.
    expect(leftOutNote("evtxtriage_events")).toBe(line);
    // The all-hits preview says what it left out.
    const preview = within(findPanel()).getByRole("list", { name: "Left out of all hits" });
    await waitFor(() => expect(preview).toHaveTextContent(line));
    overrideCommand("find_row_ids", () => ({ ids: [findRowIdsIp().ids[3]], left_out: ["evtxtriage_events"] }));
    await user.click(within(findPanel()).getByRole("button", { name: "Mark all 1 suspicious" }));
    await waitFor(() => expect(callsOf("mark_set")).toHaveLength(1));
    await waitFor(() => expect(within(findPanel()).getByRole("status", { name: "Find action" })).toHaveTextContent("1 row marked suspicious"));
    const marked = within(findPanel()).getByRole("list", { name: "Left out of mark all" });
    expect(within(marked).getAllByRole("listitem").map((li) => li.textContent)).toEqual([line]);

    // Broken down, the relation is in: what Mark all said before (left out, n marked) is no longer shown.
    answerNoteThenHits();
    await user.click(within(commonList()).getByRole("button", { name: "Break down evtxtriage_events" }));
    await waitFor(() => expect(within(findPanel()).queryByRole("list", { name: "Found in too many rows" })).toBeNull());
    expect(within(findPanel()).queryByRole("list", { name: "Left out of mark all" })).toBeNull();
    expect(within(findPanel()).getByRole("status", { name: "Find action" })).toHaveTextContent(/^$/);
  });

  it("mark all refused over the cap says what its count left out", async () => {
    const user = await openCase();
    overrideCommand("find_run", () => withNote());
    await find(user, IP);
    await waitFor(() => expect(commonList()).toHaveTextContent(NOTE));
    // The engine's refusal (`find_row_ids_within`) carries the count and then each left-out relation's line, in the
    // words the action uses; the window shows it whole, so the count is never read as the whole find's.
    const said = `mark all hits takes at most 10,000 rows; this find has 12,345. ${leftOutNote("evtxtriage_events")}`;
    overrideCommand("find_row_ids", () => Promise.reject({ code: "invalid", message: said }));
    await user.click(within(findPanel()).getByRole("button", { name: /^Mark all/ }));
    const refusal = await within(findPanel()).findByRole("alert");
    expect(refusal).toHaveTextContent(said);
    expect(refusal).toHaveTextContent("evtxtriage_events not included: found in more than 1,000,000 rows. Break it down to include it.");
    expect(callsOf("mark_set")).toHaveLength(0);
  });

  it("a_time_range_is_sent_as_the_engines_utc", async () => {
    const user = await openCase();
    await user.click(screen.getByRole("button", { name: "Find…" }));
    await screen.findByRole("tab", { name: "Find", selected: true });
    await user.type(within(findPanel()).getByRole("textbox", { name: "Find value" }), IP);
    await user.click(within(findPanel()).getByRole("button", { name: "time: any ▾" }));
    const range = within(findPanel()).getByRole("dialog", { name: "Time range" });
    await user.type(within(range).getByRole("textbox", { name: "From" }), "2026-01-05 02:15:00");
    await user.type(within(range).getByRole("textbox", { name: "To" }), "2026-01-05 02:16:00");
    await user.click(within(findPanel()).getByRole("button", { name: "Find" }));
    await waitFor(() => expect(callsOf("find_run")).toHaveLength(1));
    // The engine converts both bounds: the start as typed, the end to the last instant of its second.
    expect(callsOf("zone_to_utc").map((c) => { const a = c.args as { text: string; zone: string; end: boolean }; return [a.text, a.zone, a.end]; })).toEqual([
      ["2026-01-05 02:15:00", "UTC", false],
      ["2026-01-05 02:16:00", "UTC", true],
    ]);
    const table = zoneToUtc();
    const request = (callsOf("find_run")[0].args as { request: FindRequest }).request;
    expect([request.from, request.to]).toEqual([table[0].utc, table[1].utc]);

    // A time the engine refuses (the clocks went back) is shown in its words, and nothing is searched.
    const refused = table.find((c) => c.error !== null)!;
    overrideCommand("zone_to_utc", () => Promise.reject(refused.error));
    await user.click(within(findPanel()).getByRole("button", { name: "Find" }));
    await waitFor(() => expect(within(findPanel()).getByRole("alert")).toHaveTextContent("happened twice in Europe/Madrid"));
    expect(callsOf("find_run")).toHaveLength(1);
  });

  // Final review Minor (T13, ruling R-12d): with no command overridden, a time-ranged find in the mock is answered with
  // the engine's recorded answer for that very range (its hits, the rows Mark all names, its preview), not with the
  // unbounded find nor a range the mock works out; a range nobody recorded is refused, saying so. Turns red if the mock
  // answers a ranged find with the unbounded one, or filters a range itself.
  it("a_time_ranged_find_in_the_mock_replays_the_engines_recorded_range", async () => {
    const recorded = findRanged();
    const user = await openCase();
    await user.click(screen.getByRole("button", { name: "Find…" }));
    await screen.findByRole("tab", { name: "Find", selected: true });
    await user.type(within(findPanel()).getByRole("textbox", { name: "Find value" }), IP);
    await user.click(within(findPanel()).getByRole("button", { name: "time: any ▾" }));
    const range = within(findPanel()).getByRole("dialog", { name: "Time range" });
    await user.type(within(range).getByRole("textbox", { name: "From" }), "2026-01-05 02:15:00");
    await user.type(within(range).getByRole("textbox", { name: "To" }), "2026-01-05 02:16:00");
    await user.click(within(findPanel()).getByRole("button", { name: "Find" }));
    await waitFor(() => expect(footer()).toHaveTextContent("1 hit in 1 dataset"), { timeout: 4000 });
    expect((callsOf("find_run")[0].args as { request: FindRequest }).request).toEqual(recorded.request);
    expect(resultLines()).toEqual(recorded.result.hits.map((h) => `${h.relation} ${h.column} ${h.host} ${h.count}`));
    // The preview is the engine's merged list of the range.
    const preview = within(findPanel()).getByRole("table", { name: "All hits, time order" });
    await waitFor(() => expect(within(preview).getAllByRole("row")).toHaveLength(recorded.merged.items.length));
    expect(preview).toHaveTextContent(recorded.merged.items[0].row.summary);
    // Mark all names the rows the engine named for the range.
    await user.click(within(findPanel()).getByRole("button", { name: "Mark all 1 suspicious" }));
    await waitFor(() => expect(callsOf("mark_set")).toHaveLength(1));
    expect(callsOf("mark_set")[0].args).toEqual({ rows: recorded.row_ids.ids });

    // Another range: no recording, so the mock refuses it rather than inventing an answer.
    overrideCommand("zone_to_utc", (a) => Promise.resolve((a as { end: boolean }).end ? "2026-01-05T02:20:00.999999Z" : "2026-01-05T02:19:00.000000Z"));
    await user.click(within(findPanel()).getByRole("button", { name: "Find" }));
    await waitFor(() => expect(within(findPanel()).getByRole("alert")).toHaveTextContent("the mock has no recorded find"));
  });

  // Review F1: Cancel while the time range is still being converted stops the conversion too, and the run says it
  // stopped, whatever the conversion answers afterwards.
  it("cancel_during_the_time_conversion_stops_it_and_says_stopped", async () => {
    const user = await openCase();
    let refuse!: (e: unknown) => void;
    overrideCommand("zone_to_utc", () => new Promise((_resolve, reject) => (refuse = reject)));
    await user.click(screen.getByRole("button", { name: "Find…" }));
    await screen.findByRole("tab", { name: "Find", selected: true });
    await user.type(within(findPanel()).getByRole("textbox", { name: "Find value" }), IP);
    await user.click(within(findPanel()).getByRole("button", { name: "time: any ▾" }));
    await user.type(within(within(findPanel()).getByRole("dialog", { name: "Time range" })).getByRole("textbox", { name: "From" }), "2026-01-05 02:15:00");
    await user.click(within(findPanel()).getByRole("button", { name: "Find" }));
    await waitFor(() => expect(callsOf("zone_to_utc")).toHaveLength(1));
    const conversion = (callsOf("zone_to_utc")[0].args as { queryId: string }).queryId;

    await user.click(within(footer()).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(footer()).toHaveTextContent("stopped before any dataset was searched"));
    await waitFor(() => expect(callsOf("query_cancel").map((c) => (c.args as { queryIds: string[] }).queryIds).flat()).toContain(conversion));
    // The held conversion's late refusal is not drawn, and nothing is searched.
    await act(async () => refuse({ code: "invalid", message: "not a time the clock showed" }));
    await settle();
    expect(within(findPanel()).queryByRole("alert")).toBeNull();
    expect(footer()).toHaveTextContent("stopped before any dataset was searched");
    expect(callsOf("find_run")).toHaveLength(0);
  });

  // Review F2 (rounds 1 and 2): a new display zone drops the run in flight as soon as its `case-changed` arrives, before
  // the summary carrying the new zone answers: the old run's progress and answer released in that gap are never drawn.
  // What is drawn stays; the fresh run starts once the summary gives the zone, and the footer follows its progress.
  it("a_zone_change_mid_run_drops_the_old_run_and_draws_the_fresh_answer", async () => {
    const user = await openCase();
    const runs = holdFind();
    await find(user, IP);
    await waitFor(() => expect(runs).toHaveLength(1));
    const old = runs[0].queryId;
    await progress(old, "evtxtriage_events", hitsOf("evtxtriage_events"), 1);
    expect(resultLines()).toEqual(["evtxtriage_events RemoteHost WS01 3"]);

    // The shell's summary read after the change is held, so the window knows of the change but not yet the new zone.
    let releaseSummary: (() => void) | null = null;
    overrideCommand("case_summary", (args) =>
      releaseSummary === null
        ? new Promise((resolve) => (releaseSummary = () => resolve(mockCall("case_summary", args))))
        : mockCall("case_summary", args),
    );
    await act(async () => {
      await mockCall("display_zone_set", { zone: "America/New_York" });
    });
    await waitFor(() => expect(releaseSummary).not.toBeNull());
    await waitFor(() => expect(callsOf("query_cancel").map((c) => (c.args as { queryIds: string[] }).queryIds).flat()).toContain(old));
    expect(runs).toHaveLength(1); // no fresh run before the new zone is known
    expect(footer()).toHaveTextContent("the case changed: finding again…");
    expect(within(findPanel()).queryByText(/datasets searched$/)).toBeNull();

    // In the gap, the old run's late progress and answer are not drawn; what was drawn stays.
    const late: FindHit = { ...hitsOf("ext_hayabusa_csv_timeline")[0], column: "LateColumn" };
    await progress(old, "ext_hayabusa_csv_timeline", [late], 2);
    await act(async () => runs[0].answer({ ...whole, hits: [...whole.hits, late] }));
    await settle();
    expect(resultLines()).toEqual(["evtxtriage_events RemoteHost WS01 3"]);
    expect(footer()).not.toHaveTextContent("hits in");
    expect(footer()).toHaveTextContent("the case changed: finding again…");

    // The summary answers: the fresh run asks in the new zone, with the same request.
    await act(async () => releaseSummary!());
    await waitFor(() => expect(runs).toHaveLength(2));
    const fresh = runs[1].queryId;
    expect((callsOf("find_run")[1].args as { zone: string }).zone).toBe("America/New_York");
    expect(runs[1].request).toEqual(runs[0].request);

    // The footer and the counter follow the fresh run's progress, with the note, while the old lines stay drawn.
    const shown: FindHit = { ...hitsOf("evtxtriage_events")[0], first_shown: "2026-01-04 21:13:58.204000" };
    await progress(fresh, "evtxtriage_events", [shown], 1);
    expect(footer()).toHaveTextContent("the case changed: finding again… · searching 1 of 4 · Cancel");
    await progress(fresh, "ext_hayabusa_csv_timeline", hitsOf("ext_hayabusa_csv_timeline"), 2);
    expect(footer()).toHaveTextContent("the case changed: finding again… · searching 2 of 4");
    expect(within(findPanel()).getByText("2 of 4 datasets searched")).toBeInTheDocument();
    expect(resultLines()).toEqual(["evtxtriage_events RemoteHost WS01 3"]);

    // The fresh answer replaces what was drawn.
    await act(async () => runs[1].answer({ ...whole, hits: [shown, ...hitsOf("ext_hayabusa_csv_timeline")] }));
    await waitFor(() => expect(footer()).toHaveTextContent("4 hits in 2 datasets"));
    expect(footer()).not.toHaveTextContent("finding again");
    expect(resultLines()).toEqual(["evtxtriage_events RemoteHost WS01 3", "ext_hayabusa_csv_timeline Details WS01 1"]);
    expect(within(results()).getByText("2026-01-04 21:13:58.204000")).toBeInTheDocument();
    expect(within(results()).queryByText("LateColumn")).toBeNull();
    expect(runs).toHaveLength(2); // one fresh run for the one change
  });

  /** Holds the shell's next `case_summary` read until the returned function is called (later reads pass through). */
  function holdNextSummary(): { released(): boolean; release(): void } {
    let release: (() => void) | null = null;
    overrideCommand("case_summary", (args) =>
      release === null
        ? new Promise((resolve) => (release = () => resolve(mockCall("case_summary", args))))
        : mockCall("case_summary", args),
    );
    return { released: () => release !== null, release: () => release!() };
  }

  /** Find A, one relation drawn, then a zone change whose summary is held: the gap round 2's fix opened. */
  async function inTheGap() {
    const user = await openCase();
    const runs = holdFind();
    await find(user, IP);
    await waitFor(() => expect(runs).toHaveLength(1));
    await progress(runs[0].queryId, "evtxtriage_events", hitsOf("evtxtriage_events"), 1);
    const summary = holdNextSummary();
    await act(async () => {
      await mockCall("display_zone_set", { zone: "America/New_York" });
    });
    await waitFor(() => expect(summary.released()).toBe(true));
    await waitFor(() => expect(footer()).toHaveTextContent("the case changed: finding again…"));
    return { user, runs, summary };
  }

  // Review round 3: a refresh waiting on the summary never replaces a find the analyst started after the change.
  // Review round 3 and ruling R-13c: a refresh waiting on the summary never restarts A over a find B the analyst started
  // after the change; B, asked in the old zone, is asked again in the new one when the summary gives it, and B's
  // old-zone answer is not drawn after that.
  it("a_find_started_in_the_gap_is_not_replaced_by_the_pending_refresh", async () => {
    const { user, runs, summary } = await inTheGap();
    const a = runs[0].queryId;
    const input = within(findPanel()).getByRole("textbox", { name: "Find value" });
    await user.clear(input);
    await user.type(input, "WS01");
    await user.click(within(findPanel()).getByRole("button", { name: "Find" }));
    await waitFor(() => expect(runs).toHaveLength(2));
    const b = runs[1].queryId;
    expect(runs[1].request.value).toBe("WS01");
    expect((callsOf("find_run")[1].args as { zone: string }).zone).toBe("UTC"); // the new zone is not known yet
    const mine: FindHit = { ...hitsOf("evtxtriage_events")[0], column: "Computer", count: 7 };
    await progress(b, "evtxtriage_events", [mine], 1);
    expect(resultLines()).toEqual(["evtxtriage_events Computer WS01 7"]);

    // The summary answers with the new zone: B (not A) is asked again in it, and B's old-zone run is stopped.
    await act(async () => summary.release());
    await waitFor(() => expect(runs).toHaveLength(3));
    const b2 = runs[2].queryId;
    expect(runs[2].request).toEqual(runs[1].request);
    expect((callsOf("find_run")[2].args as { zone: string }).zone).toBe("America/New_York");
    expect(callsOf("query_cancel").map((c) => (c.args as { queryIds: string[] }).queryIds).flat()).toContain(b);
    expect(screen.getByRole("tab", { name: "Find: WS01", selected: true })).toBeInTheDocument();
    expect(resultLines()).toEqual(["evtxtriage_events Computer WS01 7"]); // drawn until the fresh answer comes

    // A's and B's old-zone late events are not drawn; the fresh run's answer is.
    await progress(a, "ext_hayabusa_csv_timeline", hitsOf("ext_hayabusa_csv_timeline"), 2);
    await act(async () => runs[0].answer(whole));
    const utc: FindHit = { ...mine, column: "OldZoneColumn" };
    await act(async () => runs[1].answer({ ...whole, hits: [utc], no_hit: whole.searched.slice(1) }));
    await settle();
    expect(within(results()).queryByText("OldZoneColumn")).toBeNull();
    const ny: FindHit = { ...mine, first_shown: "2026-01-04 21:13:58.204000" };
    await progress(b2, "evtxtriage_events", [ny], 1);
    expect(footer()).toHaveTextContent("searching 1 of 4");
    await act(async () => runs[2].answer({ ...whole, hits: [ny], no_hit: whole.searched.slice(1) }));
    await waitFor(() => expect(footer()).toHaveTextContent("7 hits in 1 dataset"));
    expect(resultLines()).toEqual(["evtxtriage_events Computer WS01 7"]);
    expect(within(results()).getByText("2026-01-04 21:13:58.204000")).toBeInTheDocument();
    expect(within(results()).queryByText("OldZoneColumn")).toBeNull();
    expect(runs).toHaveLength(3);
  });

  it("cancel_in_the_gap_leaves_nothing_running_and_draws_no_late_event", async () => {
    const { user, runs, summary } = await inTheGap();
    const a = runs[0].queryId;
    expect(callsOf("query_cancel").map((c) => (c.args as { queryIds: string[] }).queryIds).flat()).toContain(a);
    await user.click(within(footer()).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(footer()).toHaveTextContent("stopped after 1 of 4 datasets"));
    expect(within(footer()).queryByRole("button", { name: "Cancel" })).toBeNull();

    // The summary answers: no refresh is asked for.
    await act(async () => summary.release());
    await settle();
    expect(runs).toHaveLength(1);

    // A's late progress and answer are not drawn.
    const late: FindHit = { ...hitsOf("ext_hayabusa_csv_timeline")[0], column: "LateColumn" };
    await progress(a, "ext_hayabusa_csv_timeline", [late], 2);
    await act(async () => runs[0].answer({ ...whole, hits: [...whole.hits, late] }));
    await settle();
    expect(resultLines()).toEqual(["evtxtriage_events RemoteHost WS01 3"]);
    expect(footer()).toHaveTextContent("stopped after 1 of 4 datasets");
    expect(runs).toHaveLength(1);
  });

  it("cancel_after_a_find_started_in_the_gap_stops_that_find", async () => {
    const { user, runs, summary } = await inTheGap();
    const input = within(findPanel()).getByRole("textbox", { name: "Find value" });
    await user.clear(input);
    await user.type(input, "WS01");
    await user.click(within(findPanel()).getByRole("button", { name: "Find" }));
    await waitFor(() => expect(runs).toHaveLength(2));
    const b = runs[1].queryId;
    await user.click(within(footer()).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(callsOf("query_cancel").map((c) => (c.args as { queryIds: string[] }).queryIds).flat()).toContain(b));
    await act(async () => runs[1].answer({ ...whole, hits: [], common: [], searched: [], no_hit: [], hosts_not_seen: [], cancelled: true }));
    await waitFor(() => expect(footer()).toHaveTextContent("stopped after 0 of 4 datasets"));
    await act(async () => summary.release());
    await settle();
    expect(runs).toHaveLength(2); // nothing asked again
  });

  // Review round 4: Cancel is final. The test above lets the cancelled answer come before the summary; here the summary
  // (with the new zone, which B was not asked in) comes first, while B's cancelled answer is still on its way.
  it("a_find_cancelled_in_the_gap_is_not_asked_again_when_the_summary_comes_before_its_cancelled_answer", async () => {
    const { user, runs, summary } = await inTheGap();
    const input = within(findPanel()).getByRole("textbox", { name: "Find value" });
    await user.clear(input);
    await user.type(input, "WS01");
    await user.click(within(findPanel()).getByRole("button", { name: "Find" }));
    await waitFor(() => expect(runs).toHaveLength(2));
    const b = runs[1].queryId;
    const mine: FindHit = { ...hitsOf("evtxtriage_events")[0], column: "Computer", count: 7 };
    await progress(b, "evtxtriage_events", [mine], 1);
    await user.click(within(footer()).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(callsOf("query_cancel").map((c) => (c.args as { queryIds: string[] }).queryIds).flat()).toContain(b));

    // The summary answers first: B asked in UTC, the case is now on New York time, and still nothing is asked.
    await act(async () => summary.release());
    await settle();
    expect(runs).toHaveLength(2);
    expect(callsOf("find_run").map((c) => (c.args as { zone: string }).zone)).toEqual(["UTC", "UTC"]);
    // Cancel shows at once: the run says it stopped, with what had arrived, and offers no Cancel.
    expect(footer()).toHaveTextContent("stopped after 1 of 4 datasets");
    expect(within(footer()).queryByRole("button", { name: "Cancel" })).toBeNull();
    expect(footer()).not.toHaveTextContent("finding again");

    // B's cancelled answer, last: the engine's account of how far it got is drawn, and nothing is asked after it either.
    const second: FindHit = { ...hitsOf("ext_hayabusa_csv_timeline")[0], count: 2 };
    await act(async () =>
      runs[1].answer({
        hits: [mine, second], common: [], searched: ["evtxtriage_events", "ext_hayabusa_csv_timeline"], no_hit: [], hosts_not_seen: [], total: 4, cancelled: true,
      }),
    );
    await waitFor(() => expect(footer()).toHaveTextContent("stopped after 2 of 4 datasets"));
    expect(resultLines()).toEqual(["evtxtriage_events Computer WS01 7", "ext_hayabusa_csv_timeline Details WS01 2"]);
    await settle();
    expect(runs).toHaveLength(2);
  });

  // Review round 4: a completed find whose refresh waits for the summary. Cancel drops the refresh for good: its whole
  // answer stays drawn as it is, and the summary, though it gives another zone than the one A asked in, asks nothing.
  it("a_completed_find_whose_refresh_is_cancelled_in_the_gap_is_not_asked_again", async () => {
    const user = await openCase();
    const runs = holdFind();
    await find(user, IP);
    await waitFor(() => expect(runs).toHaveLength(1));
    await act(async () => runs[0].answer(whole));
    await waitFor(() => expect(footer()).toHaveTextContent("4 hits in 2 datasets"));
    const lines = ["evtxtriage_events RemoteHost WS01 3", "ext_hayabusa_csv_timeline Details WS01 1"];
    expect(resultLines()).toEqual(lines);
    const summary = holdNextSummary();
    await act(async () => {
      await mockCall("display_zone_set", { zone: "America/New_York" });
    });
    await waitFor(() => expect(summary.released()).toBe(true));
    await waitFor(() => expect(footer()).toHaveTextContent("the case changed: finding again…"));

    await user.click(within(footer()).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(footer()).not.toHaveTextContent("finding again"));
    await act(async () => summary.release());
    await settle();
    expect(runs).toHaveLength(1);
    // What was drawn stays: A's whole answer, said as whole (nothing of A was stopped), with no Cancel left.
    expect(resultLines()).toEqual(lines);
    expect(footer()).toHaveTextContent("4 hits in 2 datasets");
    expect(within(footer()).queryByRole("button", { name: "Cancel" })).toBeNull();
  });

  // Review round 4: the same completed find, its refresh already running when Cancel is pressed. Before the engine's
  // cancelled answer comes, the case changes again: the cancelled refresh is not asked again by that change's summary,
  // in either order of the summary and the cancelled answer, and the answer (of the case as it was) is not drawn.
  it.each(["the summary first", "the cancelled answer first"])(
    "a_cancelled_refresh_is_not_asked_again_when_the_case_changes_before_its_cancelled_answer (%s)",
    async (order) => {
      const user = await openCase();
      const runs = holdFind();
      await find(user, IP);
      await waitFor(() => expect(runs).toHaveLength(1));
      await act(async () => runs[0].answer(whole));
      await waitFor(() => expect(footer()).toHaveTextContent("4 hits in 2 datasets"));
      await act(async () => {
        await mockCall("display_zone_set", { zone: "America/New_York" });
      });
      await waitFor(() => expect(runs).toHaveLength(2));
      const refresh = runs[1].queryId;
      const shown: FindHit = { ...hitsOf("evtxtriage_events")[0], first_shown: "2026-01-04 21:13:58.204000" };
      await progress(refresh, "evtxtriage_events", [shown], 1);
      expect(footer()).toHaveTextContent("the case changed: finding again… · searching 1 of 4 · Cancel");

      await user.click(within(footer()).getByRole("button", { name: "Cancel" }));
      await waitFor(() => expect(callsOf("query_cancel").map((c) => (c.args as { queryIds: string[] }).queryIds).flat()).toContain(refresh));
      const summary = holdNextSummary();
      await act(async () => {
        await mockCall("display_zone_set", { zone: "Europe/Madrid" });
      });
      await waitFor(() => expect(summary.released()).toBe(true));

      const late: FindHit = { ...hitsOf("ext_hayabusa_csv_timeline")[0], column: "LateColumn" };
      const answer = () =>
        act(async () =>
          runs[1].answer({
            hits: [shown, late], common: [], searched: ["evtxtriage_events", "ext_hayabusa_csv_timeline"], no_hit: [], hosts_not_seen: [], total: 4, cancelled: true,
          }),
        );
      const release = () => act(async () => summary.release());
      if (order === "the summary first") {
        await release();
        await settle();
        await answer();
      } else {
        await answer();
        await settle();
        await release();
      }
      await settle();
      expect(runs).toHaveLength(2);
      // Review round 5: what was drawn before the change stays drawn. The lines are A's, not the one the refresh had
      // streamed nor those of its late answer, and the footer says the refresh stopped and how far it had got.
      expect(resultLines()).toEqual(["evtxtriage_events RemoteHost WS01 3", "ext_hayabusa_csv_timeline Details WS01 1"]);
      expect(within(results()).queryByText("2026-01-04 21:13:58.204000")).toBeNull();
      expect(within(results()).queryByText("LateColumn")).toBeNull();
      expect(footer()).toHaveTextContent("the case changed: finding again stopped after 1 of 4 datasets");
      expect(within(footer()).queryByRole("button", { name: "Cancel" })).toBeNull();
    },
  );

  // Review round 5: Cancel of a refresh that is running never changes which lines are drawn. They stay A's, from before
  // the change, and the footer says so: first while the refresh has drawn nothing, then when its cancelled answer
  // comes with a partial result. An ordinary find cancelled mid-stream keeps its own lines, as
  // `cancel_keeps_what_arrived_and_says_stopped` pins.
  it("cancel_of_a_running_refresh_keeps_the_lines_drawn_before_the_change", async () => {
    const user = await openCase();
    const runs = holdFind();
    await find(user, IP);
    await waitFor(() => expect(runs).toHaveLength(1));
    await act(async () => runs[0].answer(whole));
    await waitFor(() => expect(footer()).toHaveTextContent("4 hits in 2 datasets"));
    const lines = ["evtxtriage_events RemoteHost WS01 3", "ext_hayabusa_csv_timeline Details WS01 1"];
    expect(resultLines()).toEqual(lines);
    await act(async () => {
      await mockCall("display_zone_set", { zone: "America/New_York" });
    });
    await waitFor(() => expect(runs).toHaveLength(2));
    const refresh = runs[1].queryId;
    await waitFor(() => expect(footer()).toHaveTextContent("the case changed: finding again…"));

    // The refresh has streamed nothing yet: Cancel does not empty the table.
    await user.click(within(footer()).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(callsOf("query_cancel").map((c) => (c.args as { queryIds: string[] }).queryIds).flat()).toContain(refresh));
    await waitFor(() => expect(within(footer()).queryByRole("button", { name: "Cancel" })).toBeNull());
    expect(resultLines()).toEqual(lines);
    expect(footer()).toHaveTextContent("the case changed: finding again stopped before any dataset was searched");

    // Its cancelled answer: the footer says how far it got, and its partial hits do not take the place of A's lines.
    const partial: FindHit = { ...hitsOf("evtxtriage_events")[0], column: "PartialColumn", count: 9 };
    await act(async () =>
      runs[1].answer({ hits: [partial], common: [], searched: ["evtxtriage_events"], no_hit: [], hosts_not_seen: [], total: 4, cancelled: true }),
    );
    await waitFor(() => expect(footer()).toHaveTextContent("the case changed: finding again stopped after 1 of 4 datasets"));
    expect(resultLines()).toEqual(lines);
    expect(within(results()).queryByText("PartialColumn")).toBeNull();
    // What the lines are is still said: A's own account, from before the change, with the hosts it did not see.
    expect(footer()).toHaveTextContent("before the change: 4 hits in 2 datasets");
    expect(footer()).toHaveTextContent("SRV01: not seen");
    expect(runs).toHaveLength(2);
  });

  // Final review I1: while the lines drawn are from before a change of the case, the actions (which act on the case as
  // it is now) are off, through the refresh and after it is stopped; the fresh whole answer turns them on again. Turns
  // red if any of the four stays enabled while the held lines are drawn.
  it("actions_are_off_while_the_lines_are_from_before_the_change", async () => {
    const user = await openCase();
    const runs = holdFind();
    await find(user, IP);
    await waitFor(() => expect(runs).toHaveLength(1));
    await act(async () => runs[0].answer(whole));
    await waitFor(() => expect(footer()).toHaveTextContent("4 hits in 2 datasets"));
    const actions = () => [
      within(findPanel()).getByRole("button", { name: "Open all hits as one time-ordered tab" }),
      within(findPanel()).getByRole("button", { name: "Add as IOC…" }),
      within(findPanel()).getByRole("button", { name: "Mark all 4 suspicious" }),
      within(findPanel()).getByRole("button", { name: "Highlight in every grid" }),
    ];
    for (const b of actions()) expect(b).toBeEnabled();

    await act(async () => {
      await mockCall("display_zone_set", { zone: "America/New_York" });
    });
    await waitFor(() => expect(runs).toHaveLength(2));
    await waitFor(() => expect(footer()).toHaveTextContent("the case changed: finding again…"));
    expect(resultLines()).toEqual(["evtxtriage_events RemoteHost WS01 3", "ext_hayabusa_csv_timeline Details WS01 1"]);
    for (const b of actions()) expect(b).toBeDisabled();
    // Clicking one does nothing: no row ids are asked, no tab opens.
    await user.click(actions()[2]);
    expect(callsOf("find_row_ids")).toHaveLength(0);

    // The refresh's own answer, of the case as it is: the actions are on again.
    await act(async () => runs[1].answer(whole));
    await waitFor(() => expect(footer()).toHaveTextContent("4 hits in 2 datasets"));
    for (const b of actions()) expect(b).toBeEnabled();
  });

  // Final review I1: a refresh stopped by Cancel leaves the old lines drawn, and the actions stay off until a find of
  // the case as it is answers.
  it("actions_stay_off_after_a_refresh_is_cancelled_until_a_fresh_find_answers", async () => {
    const user = await openCase();
    const runs = holdFind();
    await find(user, IP);
    await waitFor(() => expect(runs).toHaveLength(1));
    await act(async () => runs[0].answer(whole));
    await waitFor(() => expect(footer()).toHaveTextContent("4 hits in 2 datasets"));
    await act(async () => {
      await mockCall("display_zone_set", { zone: "America/New_York" });
    });
    await waitFor(() => expect(runs).toHaveLength(2));
    await user.click(within(footer()).getByRole("button", { name: "Cancel" }));
    await act(async () =>
      runs[1].answer({ hits: [], common: [], searched: [], no_hit: [], hosts_not_seen: [], total: 4, cancelled: true }),
    );
    await waitFor(() => expect(footer()).toHaveTextContent("the case changed: finding again stopped"));
    const mark = within(findPanel()).getByRole("button", { name: "Mark all 4 suspicious" });
    expect(mark).toBeDisabled();
    expect(within(findPanel()).getByRole("button", { name: "Highlight in every grid" })).toBeDisabled();

    await user.click(within(findPanel()).getByRole("button", { name: "Find" }));
    await waitFor(() => expect(runs).toHaveLength(3));
    await act(async () => runs[2].answer(whole));
    await waitFor(() => expect(footer()).toHaveTextContent("4 hits in 2 datasets"));
    expect(within(findPanel()).getByRole("button", { name: "Mark all 4 suspicious" })).toBeEnabled();
  });

  // Review F3: Escape closes a picker and gives focus back to the button that opened it.
  it("escape_closes_the_hosts_picker_and_focus_returns_to_its_button", async () => {
    const user = await openCase();
    await user.click(screen.getByRole("button", { name: "Find…" }));
    await screen.findByRole("tab", { name: "Find", selected: true });
    const button = within(findPanel()).getByRole("button", { name: "Hosts: all 2 ▾" });
    await user.click(button);
    const picker = within(findPanel()).getByRole("dialog", { name: "Hosts" });
    await waitFor(() => expect(picker.contains(document.activeElement)).toBe(true));
    await user.keyboard("{Escape}");
    expect(within(findPanel()).queryByRole("dialog", { name: "Hosts" })).toBeNull();
    expect(button).toHaveFocus();
  });

  it("escape_closes_the_time_picker_and_focus_returns_to_its_button", async () => {
    const user = await openCase();
    await user.click(screen.getByRole("button", { name: "Find…" }));
    await screen.findByRole("tab", { name: "Find", selected: true });
    const button = within(findPanel()).getByRole("button", { name: "time: any ▾" });
    await user.click(button);
    const picker = within(findPanel()).getByRole("dialog", { name: "Time range" });
    await waitFor(() => expect(within(picker).getByRole("textbox", { name: "From" })).toHaveFocus());
    await user.keyboard("{Escape}");
    expect(within(findPanel()).queryByRole("dialog", { name: "Time range" })).toBeNull();
    expect(button).toHaveFocus();
  });
});
