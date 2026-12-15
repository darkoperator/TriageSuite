// The Stack tab (screen 04's right half) and K on a grid cell. Against the mock backend through the real `api.ts`, with
// the whole shell mounted, so a tab the Stack tab opens is the shell's. The tests stack the recorded relation
// `evtxtriage_events`, whose stacks the mock replays from the engine's recorded answers by request (`stack_answers`):
// by Channel unfiltered, and over the chip *Filter in* makes on the first row's Channel by EventId, then by up to four
// columns. A test that needs NULL, the empty string and the marks answers with the engine's recorded stack of a loaded
// file's `Gap` column (`stack_gaps`) and the chips the engine gave for each key; one that needs more than a page answers
// with the engine's pages of a 1,005-value stack (`stack_many`); a test that holds an answer back answers `stack` itself.
import { EditorView } from "@codemirror/view";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { GridState } from "../contract/generated/GridState";
import type { Stack } from "../contract/generated/Stack";
import { mockCall } from "../mock/backend";
import { HOSTILE } from "../mock/generated";
import Shell from "../shell/Shell";
import { callsOf, overrideCommand } from "../test/backend";
import { notebookList, stackAnswers, stackGaps, stackMany, stackOpenChipsGaps, type RecordedStack } from "../test/fixtures";
import { displaySafe } from "../text";

vi.mock("../grid/measure", () => ({ measureText: vi.fn(() => 50) }));
vi.mock("../dialogs", () => ({
  pickNewCasePath: vi.fn(), pickCaseFile: vi.fn(), pickRunFolder: vi.fn(), pickCsvFile: vi.fn(), pickCsvSavePath: vi.fn(),
}));

// jsdom has no layout: every element is 1200 x 440, and scrollTop is kept per element so a grid can scroll. CodeMirror
// (the SQL tab a stack opens) measures text with ranges that have no rectangles in jsdom: they are given empty ones.
const scrollTops = new WeakMap<Element, number>();
const noRect = () => ({ x: 0, y: 0, width: 0, height: 0, top: 0, left: 0, right: 0, bottom: 0, toJSON: () => ({}) }) as DOMRect;
beforeEach(() => {
  localStorage.clear();
  Object.defineProperty(Range.prototype, "getClientRects", {
    configurable: true,
    value: () => Object.assign([], { item: () => null }) as unknown as DOMRectList,
  });
  Object.defineProperty(Range.prototype, "getBoundingClientRect", { configurable: true, value: noRect });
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

// ---- the recorded answers ---------------------------------------------------------------------------------------------
const EVENTS = "evtxtriage_events";
/** The recorded answer of `by` in `order`, over the Channel chip unless `unfiltered`. */
const answerOf = (by: string[], order = "rarest", unfiltered = false): RecordedStack => {
  const a = stackAnswers().find((r) => r.by.join() === by.join() && r.order === order && (r.state.chips.length === 0) === unfiltered);
  if (!a) throw new Error(`no recorded stack by ${by.join()}`);
  return a;
};

// ---- helpers ------------------------------------------------------------------------------------------------------------
type User = ReturnType<typeof userEvent.setup>;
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

async function openCase(): Promise<User> {
  const user = userEvent.setup();
  render(<Shell />);
  await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
  await screen.findByRole("tab", { name: "Overview" });
  return user;
}

/** The recorded relation's grid, showing rows. */
async function openGrid(user: User) {
  const left = screen.getByRole("complementary", { name: "Case" });
  await user.click(within(left).getByRole("button", { name: new RegExp(`^${EVENTS}`) }));
  await screen.findByRole("tab", { name: new RegExp(`^${EVENTS}`), selected: true });
  await waitFor(() => expect(dataRows().length).toBeGreaterThan(5));
  await waitFor(() => expect(cellOf(rowOf(0), "Channel").textContent).not.toBe(""));
}

/** The grid filtered in on its first row's Channel: the chip the recorder stacked over. */
async function openFilteredGrid(user: User) {
  await openGrid(user);
  fireEvent.contextMenu(cellOf(rowOf(0), "Channel"));
  await user.click(await screen.findByRole("menuitem", { name: "Filter in" }));
  await waitFor(() => expect(lastGridState().chips).toHaveLength(1));
  expect(lastGridState().chips[0].filter).toEqual(answerOf(["EventId"]).state.chips[0].filter);
  await waitFor(() => expect(cellOf(rowOf(0), "EventId").textContent).not.toBe(""));
}

/** K on `column` of the first row: the Stack tab it opens, shown. */
async function pressK(user: User, column: string) {
  await user.click(cellOf(rowOf(0), column));
  await user.keyboard("k");
  await screen.findByRole("tab", { name: `Stack: ${EVENTS}.${column}`, selected: true });
}

/** K on EventId, the grid filtered on Channel. */
async function stackOnEventId(user: User) {
  await openFilteredGrid(user);
  await pressK(user, "EventId");
}

const panel = () => screen.getByRole("tabpanel", { name: /^Stack/ });
const table = () => within(panel()).getByRole("table", { name: "Stack" });
/** The stack's lines, each as its cells' text. */
const lines = () =>
  within(table())
    .queryAllByRole("row")
    .slice(1)
    .map((r) => within(r).getAllByRole("cell").map((c) => c.textContent));
/** The table's header names, the mark and bar columns left out. */
const headers = () => within(table()).getAllByRole("columnheader").map((h) => h.textContent).filter((t) => t !== "");
const status = () => within(panel()).getByRole("status", { name: "Stack status" });
const stackArgs = (i: number) =>
  callsOf("stack")[i].args as { state: GridState; by: string[]; order: string; zone: string; queryId: string; limit: number; offset: number };
/** What a recorded stack's lines read: value cells, count, hosts and times as the engine gave them. */
const linesOf = (s: Stack) =>
  s.rows.map((r) => [...r.values.map((v) => v ?? "(null)"), `${r.count}`, `${r.hosts} of ${s.hosts_total}`, r.first_shown ?? "—", r.last_shown ?? "—"]);
/** The drawn lines without the mark glyph and the bar. */
const drawnLines = () => lines().map((l) => l.slice(1, -1));
/** The stack and its chips answered from the engine's recorded `Gap` stack. */
function answerGaps() {
  overrideCommand("stack", () => Promise.resolve(stackGaps()));
  overrideCommand("stack_open_chips", (args) => {
    const key = (args as { key: string }).key;
    return Promise.resolve(stackOpenChipsGaps().find((o) => o.key === key)!.chips);
  });
}
type Held = { queryId: string; answer(s: Stack): void };
/** `stack` held: each call's query id, and a way to answer it. */
function holdStacks(): Held[] {
  const held: Held[] = [];
  overrideCommand("stack", (args) => new Promise((resolve) => held.push({ queryId: (args as { queryId: string }).queryId, answer: resolve })));
  return held;
}
const cancelled = () => callsOf("query_cancel").flatMap((c) => (c.args as { queryIds: string[] }).queryIds);
const sqlPanel = () => screen.getByRole("tabpanel", { name: /^SQL/ });
const sqlText = () => EditorView.findFromDOM(sqlPanel().querySelector(".cm-editor") as HTMLElement)!.state.doc.toString();

// ---- tests ----------------------------------------------------------------------------------------------------------------
describe("the Stack tab", () => {
  it("k_opens_a_stack_of_the_column_over_the_current_filter", async () => {
    const user = await openCase();
    await openFilteredGrid(user);
    const source = lastGridState();

    // Keys are inactive while a text field has focus: K typed into the grid's search box is text.
    await user.click(screen.getByRole("searchbox", { name: "Search" }));
    await user.keyboard("k");
    expect(screen.queryByRole("tab", { name: /^Stack/ })).toBeNull();
    await user.clear(screen.getByRole("searchbox", { name: "Search" }));

    await pressK(user, "EventId");
    await waitFor(() => expect(callsOf("stack")).toHaveLength(1));
    const asked = stackArgs(0);
    // The grid's filter as it was when K was pressed, the cell's column, rarest first, in the display zone.
    expect(asked.state.relation).toBe(EVENTS);
    expect(asked.state.chips).toEqual(source.chips);
    expect(asked.state.search).toEqual(source.search);
    expect(asked.state.hosts).toEqual(source.hosts);
    expect(asked).toMatchObject({ by: ["EventId"], order: "rarest", zone: "UTC", offset: 0, limit: 1000 });
    // The filter is shown read-only: its chips' labels, and nothing to remove them with.
    const over = within(panel()).getByRole("list", { name: "Current filter" });
    expect(within(over).getByText(source.chips[0].label)).toBeInTheDocument();
    expect(within(over).queryByRole("button")).toBeNull();
    expect(within(panel()).getByRole("combobox", { name: "Over" })).toHaveValue("filter");

    // The engine's answer for that column and filter is drawn: its header, its values, counts, hosts and times.
    const recorded = answerOf(["EventId"]);
    await waitFor(() => expect(drawnLines()).toEqual(linesOf(recorded.stack)));
    expect(headers()).toEqual(["EventId", "Count ↑", "Hosts", "First seen", "Last seen"]);
    expect(within(panel()).getByText(`${recorded.stack.distinct} values · ${recorded.stack.rows_counted} rows`)).toBeInTheDocument();

    // A value opens its rows: the stack's filter with the engine's chips for that value's key.
    const first = recorded.stack.rows[0];
    await user.click(within(table()).getByRole("button", { name: first.values[0]! }));
    await waitFor(() => expect(callsOf("stack_open_chips")).toHaveLength(1));
    expect(callsOf("stack_open_chips")[0].args).toMatchObject({ by: ["EventId"], key: first.key, state: asked.state });
    const opened = [...source.chips, ...recorded.opens[0].chips];
    await screen.findByRole("tab", { name: [EVENTS, ...opened.map((c) => c.label)].join(" · "), selected: true });
    await waitFor(() => expect(lastGridState().chips).toEqual(opened));

    // The key strip names K on a grid.
    expect(screen.getByLabelText("Keys")).toHaveTextContent("K stack column");
  });

  it("whole_dataset_drops_the_chips", async () => {
    const user = await openCase();
    await stackOnEventId(user);
    await waitFor(() => expect(callsOf("stack")).toHaveLength(1));
    expect(stackArgs(0).state.chips).toHaveLength(1);

    await user.selectOptions(within(panel()).getByRole("combobox", { name: "Over" }), "all");
    await waitFor(() => expect(callsOf("stack")).toHaveLength(2));
    expect(stackArgs(1).state.chips).toEqual([]);
    expect(stackArgs(1).by).toEqual(["EventId"]);
    expect(within(panel()).queryByRole("list", { name: "Current filter" })).toBeNull();

    // Back to the current filter: the chips K took are asked again.
    await user.selectOptions(within(panel()).getByRole("combobox", { name: "Over" }), "filter");
    await waitFor(() => expect(callsOf("stack")).toHaveLength(3));
    expect(stackArgs(2).state.chips).toEqual(stackArgs(0).state.chips);
  });

  it("null_and_empty_are_listed_apart_and_open_their_rows", async () => {
    answerGaps();
    const user = await openCase();
    await stackOnEventId(user);
    await waitFor(() => expect(lines()).toHaveLength(6));
    // NULL and the empty string are placeholders, each its own line; the texts that read like them are text.
    const nullValue = within(table()).getByRole("button", { name: "null value" });
    const emptyValue = within(table()).getByRole("button", { name: "empty value" });
    expect(nullValue).toHaveTextContent("(null)");
    expect(emptyValue).toHaveTextContent("(empty)");
    expect(nullValue.querySelector(".stack-placeholder")).not.toBeNull();
    expect(emptyValue.querySelector(".stack-placeholder")).not.toBeNull();
    const textNull = within(table()).getByRole("button", { name: "(null)" });
    const textEmpty = within(table()).getByRole("button", { name: "(empty)" });
    expect(textNull.querySelector(".stack-placeholder")).toBeNull();
    expect(textEmpty.querySelector(".stack-placeholder")).toBeNull();
    expect(lines().map((l) => l[2])).toEqual(["3", "2", "1", "1", "1", "1"]);

    const over = stackArgs(0).state.chips;
    const gaps = stackGaps();
    const chipsOf = (i: number) => stackOpenChipsGaps()[i].chips;
    /** Clicks `name` in the stack and returns to it once its rows' tab, ending in `last`, is open with `chips`. */
    const open = async (name: string, last: RegExp, i: number) => {
      await user.click(within(table()).getByRole("button", { name }));
      await waitFor(() => expect((callsOf("stack_open_chips").at(-1)!.args as { key: string }).key).toBe(gaps.rows[i].key));
      await screen.findByRole("tab", { name: last, selected: true });
      await waitFor(() => expect(lastGridState().chips).toEqual([...over, ...chipsOf(i)]));
      await user.click(screen.getByRole("tab", { name: /^Stack/ }));
    };
    // NULL opens its rows with the engine's chip: is empty and not "".
    await open("null value", /Gap is \(null\)$/, 0);
    expect(chipsOf(0)[0].filter).toEqual({
      and: [
        { column: "Gap", op: "is_empty", value: null, case_sensitive: true },
        { column: "Gap", op: "ne", value: "", case_sensitive: true },
      ],
    });
    // The empty string opens its rows with the engine's chip: equals "".
    await open("empty value", /Gap is \(empty\)$/, 1);
    expect(chipsOf(1)[0].filter).toEqual({ column: "Gap", op: "eq", value: "", case_sensitive: true });
    // A value with a quote opens exactly its rows: the chip the engine gave for its key.
    await open("it's", /Gap = it's$/, 4);
    expect(chipsOf(4)[0].filter).toEqual({ column: "Gap", op: "eq", value: "it's", case_sensitive: true });
  });

  it("marks_show_per_value", async () => {
    answerGaps();
    const user = await openCase();
    await stackOnEventId(user);
    await waitFor(() => expect(lines()).toHaveLength(6));
    const markOf = (name: string) => {
      const line = within(table()).getByRole("button", { name }).closest("tr")!;
      return within(line).queryByRole("img")?.getAttribute("aria-label") ?? null;
    };
    // The most severe mark among a value's rows: NULL has a Malicious and a Suspicious row.
    expect(markOf("null value")).toBe("malicious");
    expect(markOf("(null)")).toBe("agent: malicious");
    expect(markOf("x")).toBe("suspicious");
    expect(markOf("empty value")).toBeNull();
    expect(markOf("it's")).toBeNull();
  });

  it("hosts_one_of_many_is_highlighted", async () => {
    const user = await openCase();
    await openGrid(user);
    await pressK(user, "Channel");
    const recorded = answerOf(["Channel"], "rarest", true);
    await waitFor(() => expect(drawnLines()).toEqual(linesOf(recorded.stack)));
    const hostsCell = (value: string) => within(within(table()).getByRole("button", { name: value }).closest("tr")!).getAllByRole("cell")[3];
    // Sysmon is on one host of the two: amber. Security is on both: not.
    expect(hostsCell("Sysmon")).toHaveTextContent("1 of 2");
    expect(hostsCell("Sysmon").querySelector(".stack-one-host")).not.toBeNull();
    expect(hostsCell("Security")).toHaveTextContent("2 of 2");
    expect(hostsCell("Security").querySelector(".stack-one-host")).toBeNull();
    // The count bar is drawn from the counts: the commonest value's is the longest.
    const bar = (value: string) => within(table()).getByRole("button", { name: value }).closest("tr")!.querySelector<HTMLElement>(".stack-bar-fill")!;
    expect(bar("Security").style.width).toBe("100%");
    expect(bar("Sysmon").style.width).toBe(`${(3 / 8) * 100}%`);
  });

  it("counts_match_count_view_for_the_same_filter", async () => {
    const user = await openCase();
    await stackOnEventId(user);
    const recorded = answerOf(["EventId"]);
    await waitFor(() => expect(lines()).toHaveLength(recorded.stack.rows.length));
    // The engine's count of the rows the same filter selects (`count_view`) is what the stack counted, line by line.
    const counted = lines().reduce((n, l) => n + Number(l[2]), 0);
    expect(counted).toBe(recorded.counts.rows);
    expect(within(panel()).getByText(`${recorded.stack.distinct} values · ${recorded.counts.rows} rows`)).toBeInTheDocument();
    expect(recorded.counts.rows).toBeLessThan(recorded.counts.total); // the filter narrows: the parity is not the whole relation's
  });

  it("four_columns_at_most", async () => {
    const user = await openCase();
    await stackOnEventId(user);
    const add = () => within(panel()).getByRole("combobox", { name: "Add column" });
    await waitFor(() => expect(within(add()).getAllByRole("option").length).toBeGreaterThan(3));
    for (const c of ["Channel", "Computer", "UserName"]) await user.selectOptions(add(), c);
    const by = ["EventId", "Channel", "Computer", "UserName"];
    await screen.findByRole("tab", { name: `Stack: ${EVENTS}.${by.join(", ")}`, selected: true });
    await waitFor(() => expect(stackArgs(callsOf("stack").length - 1).by).toEqual(by));
    // Four is the most: no column can be added.
    expect(add()).toBeDisabled();
    const recorded = answerOf(by);
    await waitFor(() => expect(drawnLines()).toEqual(linesOf(recorded.stack)));
    expect(headers()).toEqual([...by, "Count ↑", "Hosts", "First seen", "Last seen"]);
    // A combination opens with the engine's four chips.
    const firstLine = within(table()).getAllByRole("row")[1];
    await user.click(within(firstLine).getAllByRole("button")[0]);
    await waitFor(() => expect(lastGridState().chips).toEqual([...stackArgs(0).state.chips, ...recorded.opens[0].chips]));
    expect(recorded.opens[0].chips).toHaveLength(4);
  });

  // It draws 1,005 rows in jsdom: 11 to 13 s on a CI runner, past the
  // 20 s default on a busy one.
  it("more_than_a_page_is_truncated_and_shows_more", { timeout: 60_000 }, async () => {
    const pages = stackMany();
    overrideCommand("stack", (args) => {
      const { offset, limit } = args as { offset: number; limit: number };
      const page = pages.find((p) => p.offset === offset && p.limit === limit);
      return page ? Promise.resolve(page.stack) : Promise.reject({ code: "invalid", message: `no page at ${offset}` });
    });
    const user = await openCase();
    await stackOnEventId(user);
    await waitFor(() => expect(lines()).toHaveLength(1000));
    // More combinations follow the page: said so, with a way to read them.
    expect(within(panel()).getByText(/showing 1,000 of 1,005 values: the stack is truncated/)).toBeInTheDocument();
    expect(within(panel()).getByText("1,005 values · 1,005 rows")).toBeInTheDocument();
    await user.click(within(panel()).getByRole("button", { name: "Show more" }));
    await waitFor(() => expect(lines()).toHaveLength(1005));
    expect(stackArgs(1)).toMatchObject({ offset: 1000, limit: 1000 });
    expect(lines().at(-1)![1]).toBe(pages[1].stack.rows.at(-1)!.values[0]);
    expect(within(panel()).queryByText(/the stack is truncated/)).toBeNull();
    expect(within(panel()).queryByRole("button", { name: "Show more" })).toBeNull();
  });

  it("save_stack_adds_a_notebook_query", async () => {
    const user = await openCase();
    await stackOnEventId(user);
    await waitFor(() => expect(callsOf("stack")).toHaveLength(1));
    await user.click(within(panel()).getByRole("button", { name: "Save stack" }));
    await waitFor(() => expect(callsOf("notebook_add")).toHaveLength(1));
    // The engine's SQL of the stack shown, asked with what the stack was asked with.
    const sqlAsked = callsOf("stack_sql")[0].args as { state: GridState; by: string[]; order: string };
    expect(sqlAsked.state).toEqual(stackArgs(0).state);
    expect(sqlAsked).toMatchObject({ by: ["EventId"], order: "rarest" });
    const title = `Stack: ${EVENTS}.EventId`;
    expect(callsOf("notebook_add")[0].args).toEqual({ title, sql: answerOf(["EventId"]).sql, description: "" });
    await waitFor(() => expect(within(panel()).getByRole("status", { name: "Stack action" })).toHaveTextContent(`Saved to the notebook as “${title}”.`));

    // The engine's refusal is shown in its words, in place.
    overrideCommand("notebook_add", () => Promise.reject({ code: "invalid", message: "a notebook title is 1 to 200 characters" }));
    await user.click(within(panel()).getByRole("button", { name: "Save stack" }));
    expect(await within(panel()).findByRole("alert")).toHaveTextContent("a notebook title is 1 to 200 characters");
  });

  it("open_as_sql_opens_a_sql_tab_with_the_text", async () => {
    const user = await openCase();
    await stackOnEventId(user);
    await waitFor(() => expect(callsOf("stack")).toHaveLength(1));
    await user.selectOptions(within(panel()).getByRole("combobox", { name: "Order" }), "commonest");
    await waitFor(() => expect(callsOf("stack")).toHaveLength(2));
    await user.click(within(panel()).getByRole("button", { name: "Open as SQL" }));
    await screen.findByRole("tab", { name: "SQL", selected: true });
    expect(callsOf("stack_sql")[0].args).toMatchObject({ by: ["EventId"], order: "commonest" });
    await waitFor(() => expect(sqlText()).toBe(answerOf(["EventId"], "commonest").sql));
    // Opened, not run (ruling R-14c): the analyst runs it.
    await settle();
    expect(callsOf("sql_run")).toHaveLength(0);
  });

  it("a_ready_made_stack_opens_in_sql", async () => {
    const user = await openCase();
    await stackOnEventId(user);
    const ready = within(panel()).getByRole("region", { name: "Ready-made stacks" });
    // The starter queries the engine marks as stacks (Takajo's), each a button named by its title, in the notebook's order.
    const stacks = notebookList().filter((q) => q.stack);
    expect(stacks.map((q) => q.set)).toEqual(Array(8).fill("starter"));
    await waitFor(() => expect(within(ready).getAllByRole("button").map((b) => b.textContent)).toEqual(stacks.map((q) => q.title)));
    await user.click(within(ready).getByRole("button", { name: stacks[2].title }));
    await screen.findByRole("tab", { name: "SQL", selected: true });
    await waitFor(() => expect(sqlText()).toBe(stacks[2].sql));
    await settle();
    expect(callsOf("sql_run")).toHaveLength(0);
  });

  it("a_late_stack_answer_is_not_drawn", async () => {
    const held = holdStacks();
    const user = await openCase();
    await stackOnEventId(user);
    await waitFor(() => expect(held).toHaveLength(1));

    // The order changes while the first answer is held: the first is cancelled, and its answer, released late, is not drawn.
    await user.selectOptions(within(panel()).getByRole("combobox", { name: "Order" }), "commonest");
    await waitFor(() => expect(held).toHaveLength(2));
    await waitFor(() => expect(cancelled()).toContain(held[0].queryId));
    const commonest = answerOf(["EventId"], "commonest").stack;
    await act(async () => held[1].answer(commonest));
    await waitFor(() => expect(drawnLines()).toEqual(linesOf(commonest)));
    await act(async () => held[0].answer(stackGaps()));
    await settle();
    expect(drawnLines()).toEqual(linesOf(commonest));
    expect(within(table()).queryByRole("button", { name: "null value" })).toBeNull();

    // A new display zone keeps what is drawn, with value clicks off, until the stack asked again in the zone answers.
    await act(async () => {
      await mockCall("display_zone_set", { zone: "America/New_York" });
    });
    await waitFor(() => expect(held).toHaveLength(3));
    expect(stackArgs(2)).toMatchObject({ zone: "America/New_York", order: "commonest", by: ["EventId"] });
    expect(status()).toHaveTextContent("the case changed: counting again…");
    expect(drawnLines()).toEqual(linesOf(commonest));
    const value = commonest.rows[0].values[0]!;
    expect(within(table()).getByRole("button", { name: value })).toBeDisabled();
    const shown = structuredClone(commonest);
    shown.rows[0].first_shown = "2026-01-04 21:15:44.380000";
    await act(async () => held[2].answer(shown));
    await waitFor(() => expect(within(table()).getByRole("button", { name: value })).toBeEnabled());
    expect(within(table()).getByText("2026-01-04 21:15:44.380000")).toBeInTheDocument();
    expect(status()).not.toHaveTextContent("counting again");
  });

  // Final review I2: Export CSV counts the case as it is now, so while the values drawn are from before a change it is
  // off, as the value clicks are; the fresh answer turns it on again. Turns red if the export stays enabled then.
  it("export_is_off_while_the_values_are_from_before_the_change", async () => {
    const held = holdStacks();
    const user = await openCase();
    await stackOnEventId(user);
    await waitFor(() => expect(held).toHaveLength(1));
    const recorded = answerOf(["EventId"]).stack;
    await act(async () => held[0].answer(recorded));
    await waitFor(() => expect(drawnLines()).toEqual(linesOf(recorded)));
    const exportButton = () => within(panel()).getByRole("button", { name: "Export CSV" });
    expect(exportButton()).toBeEnabled();

    await act(async () => {
      await mockCall("display_zone_set", { zone: "America/New_York" });
    });
    await waitFor(() => expect(held).toHaveLength(2));
    expect(status()).toHaveTextContent("the case changed: counting again…");
    expect(exportButton()).toBeDisabled();
    // Stopped, the values stay those from before the change, and so does the export.
    await user.click(within(status()).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(status()).toHaveTextContent("the values are from before the change"));
    expect(exportButton()).toBeDisabled();
    await user.click(exportButton());
    expect(callsOf("stack_export")).toHaveLength(0);

    // A fresh stack of the case as it is: the export is on again.
    await user.selectOptions(within(panel()).getByRole("combobox", { name: "Order" }), "commonest");
    await waitFor(() => expect(held).toHaveLength(3));
    await act(async () => held[2].answer(answerOf(["EventId"], "commonest").stack));
    await waitFor(() => expect(drawnLines()).toEqual(linesOf(answerOf(["EventId"], "commonest").stack)));
    expect(exportButton()).toBeEnabled();
  });

  it("a_value_opening_is_cancelled_when_the_stack_moves_on", async () => {
    // `stack_open_chips` held: its query id and a way to settle it.
    const opens: Array<{ queryId: string; answer(v: unknown): void; fail(e: unknown): void }> = [];
    overrideCommand("stack_open_chips", (args) =>
      new Promise((resolve, reject) => opens.push({ queryId: (args as { queryId: string }).queryId, answer: resolve, fail: reject })),
    );
    const user = await openCase();
    await stackOnEventId(user);
    const recorded = answerOf(["EventId"]);
    await waitFor(() => expect(lines()).toHaveLength(recorded.stack.rows.length));
    const value = recorded.stack.rows[0].values[0]!;
    const tabsNow = () => screen.getAllByRole("tab").length;

    // A new request (the order) while a value's rows are read: the read is cancelled, and neither its answer nor its
    // failure is drawn or reported.
    await user.click(within(table()).getByRole("button", { name: value }));
    await waitFor(() => expect(opens).toHaveLength(1));
    const before = tabsNow();
    await user.selectOptions(within(panel()).getByRole("combobox", { name: "Order" }), "commonest");
    await waitFor(() => expect(cancelled()).toContain(opens[0].queryId));
    await act(async () => opens[0].fail({ code: "not_found", message: "its rows changed" }));
    await settle();
    expect(screen.queryByText(/its rows changed/)).toBeNull();
    expect(tabsNow()).toBe(before);

    // A change of the case does the same.
    const commonest = answerOf(["EventId"], "commonest").stack;
    await waitFor(() => expect(drawnLines()).toEqual(linesOf(commonest)));
    await user.click(within(table()).getByRole("button", { name: commonest.rows[0].values[0]! }));
    await waitFor(() => expect(opens).toHaveLength(2));
    await act(async () => {
      await mockCall("display_zone_set", { zone: "America/New_York" });
    });
    await waitFor(() => expect(cancelled()).toContain(opens[1].queryId));
    await act(async () => opens[1].answer(answerOf(["EventId"], "commonest").opens[0].chips));
    await settle();
    expect(tabsNow()).toBe(before);

    // Once the stack is current again, a real failure is reported in the engine's words.
    await waitFor(() => expect(within(table()).getByRole("button", { name: commonest.rows[0].values[0]! })).toBeEnabled());
    await user.click(within(table()).getByRole("button", { name: commonest.rows[0].values[0]! }));
    await waitFor(() => expect(opens).toHaveLength(3));
    await act(async () => opens[2].fail({ code: "not_found", message: "no combination of the stack has that key: its rows changed" }));
    expect(await screen.findByText(/no combination of the stack has that key/)).toBeInTheDocument();
  });

  it("hostile_values_render_as_text", async () => {
    // The recorded stack, its text values swapped for the mock's hostile strings, and a refusal in hostile words.
    const hostile = [HOSTILE.html, HOSTILE.bidi, HOSTILE.bell, HOSTILE.joiner, HOSTILE.formula, HOSTILE.long];
    const gaps = stackGaps();
    overrideCommand("stack", () =>
      Promise.resolve({ ...gaps, rows: hostile.map((v, i) => ({ ...gaps.rows[5], key: `${i}`.padStart(64, "0"), values: [v], kinds: ["text" as const] })) }),
    );
    const user = await openCase();
    await stackOnEventId(user);
    await waitFor(() => expect(lines()).toHaveLength(hostile.length));
    expect(table().querySelector("img")).toBeNull();
    for (const v of hostile) expect(within(table()).getByRole("button", { name: displaySafe(v) })).toHaveTextContent(displaySafe(v));
    expect(table().textContent).not.toContain("‮");
    expect(table().textContent).not.toContain("\u0007");
    overrideCommand("stack", () => Promise.reject({ code: "invalid", message: HOSTILE.bidi }));
    await user.selectOptions(within(panel()).getByRole("combobox", { name: "Order" }), "commonest");
    expect(await within(panel()).findByRole("alert")).toHaveTextContent(displaySafe(HOSTILE.bidi));
  });
});
