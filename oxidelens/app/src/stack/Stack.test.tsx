// The Stack tab (screen 04's right half) and K on a grid cell. Against the mock backend through the real `api.ts`, with
// the whole shell mounted, so a tab the Stack tab opens is the shell's. The mock answers `stack` with the engine's
// recorded stack of `evtxtriage_events` by Channel whatever is asked; a test that needs NULL, the empty string and the
// marks answers with the engine's recorded stack of a loaded file's `Gap` column (`stack_gaps`) and the chips the
// engine gave for each of its keys, and a test that holds an answer back answers `stack` itself.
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
import { notebookList, stackChannel, stackGaps, stackOpenChipsGaps, stackSqlChannel } from "../test/fixtures";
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

/** The shell with mock_events' grid showing rows, one cell filter (Channel) added. */
async function openFilteredGrid(user: User) {
  const left = screen.getByRole("complementary", { name: "Case" });
  await user.click(within(left).getByRole("button", { name: /^mock_events/ }));
  await screen.findByRole("tab", { name: /mock_events/, selected: true });
  await waitFor(() => expect(dataRows().length).toBeGreaterThan(10));
  await waitFor(() => expect(cellOf(rowOf(0), "Channel").textContent).not.toBe(""));
  fireEvent.contextMenu(cellOf(rowOf(0), "Channel"));
  await user.click(await screen.findByRole("menuitem", { name: "Filter in" }));
  await waitFor(() => expect(lastGridState().chips).toHaveLength(1));
  await waitFor(() => expect(cellOf(rowOf(0), "SourceIp").textContent).not.toBe(""));
}

/** K on mock_events' SourceIp cell, the grid filtered: the Stack tab it opens, shown. */
async function stackOnSourceIp(user: User) {
  await openFilteredGrid(user);
  await user.click(cellOf(rowOf(0), "SourceIp"));
  await user.keyboard("k");
  await screen.findByRole("tab", { name: "Stack: mock_events.SourceIp", selected: true });
}

const panel = () => screen.getByRole("tabpanel", { name: /^Stack/ });
const table = () => within(panel()).getByRole("table", { name: "Stack" });
/** The stack's lines, each as its cells' text. */
const lines = () =>
  within(table())
    .queryAllByRole("row")
    .slice(1)
    .map((r) => within(r).getAllByRole("cell").map((c) => c.textContent));
const status = () => within(panel()).getByRole("status", { name: "Stack status" });
const stackArgs = (i: number) => callsOf("stack")[i].args as { state: GridState; by: string[]; order: string; zone: string; queryId: string };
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

    await user.click(cellOf(rowOf(0), "SourceIp"));
    await user.keyboard("k");
    await screen.findByRole("tab", { name: "Stack: mock_events.SourceIp", selected: true });
    await waitFor(() => expect(callsOf("stack")).toHaveLength(1));
    const asked = stackArgs(0);
    // The grid's filter as it was when K was pressed, the cell's column, rarest first, in the display zone.
    expect(asked.state.relation).toBe("mock_events");
    expect(asked.state.chips).toEqual(source.chips);
    expect(asked.state.search).toEqual(source.search);
    expect(asked.state.hosts).toEqual(source.hosts);
    expect(asked).toMatchObject({ by: ["SourceIp"], order: "rarest", zone: "UTC" });
    // The filter is shown read-only: its chips' labels, and nothing to remove them with.
    const over = within(panel()).getByRole("list", { name: "Current filter" });
    expect(within(over).getByText(source.chips[0].label)).toBeInTheDocument();
    expect(within(over).queryByRole("button")).toBeNull();
    expect(within(panel()).getByRole("combobox", { name: "Over" })).toHaveValue("filter");

    // The engine's answer is drawn: each value with its count, hosts and times as given, and the totals.
    await waitFor(() => expect(lines()).toHaveLength(2));
    expect(lines()[0]).toEqual(["●", "Sysmon", "3", "1 of 2", "2026-01-05 02:15:44.380000", "2026-01-05 02:17:02.645000", ""]);
    expect(within(panel()).getByText("2 values · 11 rows")).toBeInTheDocument();

    // The key strip names K on a grid.
    await user.click(screen.getByRole("tab", { name: /^mock_events/ }));
    expect(screen.getByLabelText("Keys")).toHaveTextContent("K stack column");
  });

  it("whole_dataset_drops_the_chips", async () => {
    const user = await openCase();
    await stackOnSourceIp(user);
    await waitFor(() => expect(callsOf("stack")).toHaveLength(1));
    expect(stackArgs(0).state.chips).toHaveLength(1);

    await user.selectOptions(within(panel()).getByRole("combobox", { name: "Over" }), "all");
    await waitFor(() => expect(callsOf("stack")).toHaveLength(2));
    expect(stackArgs(1).state.chips).toEqual([]);
    expect(stackArgs(1).by).toEqual(["SourceIp"]);
    expect(within(panel()).queryByRole("list", { name: "Current filter" })).toBeNull();

    // Back to the current filter: the chips K took are asked again.
    await user.selectOptions(within(panel()).getByRole("combobox", { name: "Over" }), "filter");
    await waitFor(() => expect(callsOf("stack")).toHaveLength(3));
    expect(stackArgs(2).state.chips).toEqual(stackArgs(0).state.chips);
  });

  it("null_and_empty_are_listed_apart_and_open_their_rows", async () => {
    answerGaps();
    const user = await openCase();
    await stackOnSourceIp(user);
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

    // Clicking NULL opens its rows: the engine's chips for its key, added to the filter the stack is over.
    const over = stackArgs(0).state.chips;
    const gaps = stackGaps();
    await user.click(nullValue);
    await waitFor(() => expect(callsOf("stack_open_chips")).toHaveLength(1));
    expect((callsOf("stack_open_chips")[0].args as { key: string }).key).toBe(gaps.rows[0].key);
    await screen.findByRole("tab", { name: /^mock_events · .* · Gap is \(null\)$/, selected: true });
    await waitFor(() => expect(lastGridState().chips).toEqual([...over, ...stackOpenChipsGaps()[0].chips]));

    // A value with a quote opens exactly its rows: the chip the engine gave for its key.
    await user.click(screen.getByRole("tab", { name: /^Stack/ }));
    await user.click(within(table()).getByRole("button", { name: "it's" }));
    await screen.findByRole("tab", { name: /Gap = it's$/, selected: true });
    await waitFor(() => expect(lastGridState().chips).toEqual([...over, ...stackOpenChipsGaps()[4].chips]));
  });

  it("marks_show_per_value", async () => {
    answerGaps();
    const user = await openCase();
    await stackOnSourceIp(user);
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
    await stackOnSourceIp(user);
    await waitFor(() => expect(lines()).toHaveLength(2));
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

  it("save_stack_adds_a_notebook_query", async () => {
    const user = await openCase();
    await stackOnSourceIp(user);
    await waitFor(() => expect(callsOf("stack")).toHaveLength(1));
    await user.click(within(panel()).getByRole("button", { name: "Save stack" }));
    await waitFor(() => expect(callsOf("notebook_add")).toHaveLength(1));
    // The engine's SQL of the stack shown, asked with what the stack was asked with.
    const sqlAsked = callsOf("stack_sql")[0].args as { state: GridState; by: string[]; order: string };
    expect(sqlAsked.state).toEqual(stackArgs(0).state);
    expect(sqlAsked).toMatchObject({ by: ["SourceIp"], order: "rarest" });
    expect(callsOf("notebook_add")[0].args).toEqual({ title: "Stack: mock_events.SourceIp", sql: stackSqlChannel(), description: "" });
    await waitFor(() => expect(within(panel()).getByRole("status", { name: "Stack action" })).toHaveTextContent("Saved to the notebook as “Stack: mock_events.SourceIp”."));

    // The engine's refusal is shown in its words, in place.
    overrideCommand("notebook_add", () => Promise.reject({ code: "invalid", message: "a notebook title is 1 to 200 characters" }));
    await user.click(within(panel()).getByRole("button", { name: "Save stack" }));
    expect(await within(panel()).findByRole("alert")).toHaveTextContent("a notebook title is 1 to 200 characters");
  });

  it("open_as_sql_opens_a_sql_tab_with_the_text", async () => {
    const user = await openCase();
    await stackOnSourceIp(user);
    await waitFor(() => expect(callsOf("stack")).toHaveLength(1));
    await user.selectOptions(within(panel()).getByRole("combobox", { name: "Order" }), "commonest");
    await waitFor(() => expect(callsOf("stack")).toHaveLength(2));
    await user.click(within(panel()).getByRole("button", { name: "Open as SQL" }));
    await screen.findByRole("tab", { name: "SQL", selected: true });
    expect(callsOf("stack_sql")[0].args).toMatchObject({ by: ["SourceIp"], order: "commonest" });
    await waitFor(() => expect(sqlText()).toBe(stackSqlChannel()));
  });

  it("a_ready_made_stack_opens_in_sql", async () => {
    const user = await openCase();
    await stackOnSourceIp(user);
    const ready = within(panel()).getByRole("region", { name: "Ready-made stacks" });
    // The starter notebook's Takajo stacks, each a button named by its title, in the notebook's order.
    const takajo = notebookList().filter((q) => q.set === "starter" && q.key.includes("-takajo_"));
    expect(takajo).toHaveLength(8);
    await waitFor(() => expect(within(ready).getAllByRole("button").map((b) => b.textContent)).toEqual(takajo.map((q) => q.title)));
    await user.click(within(ready).getByRole("button", { name: takajo[2].title }));
    await screen.findByRole("tab", { name: "SQL", selected: true });
    await waitFor(() => expect(sqlText()).toBe(takajo[2].sql));
  });

  it("a_late_stack_answer_is_not_drawn", async () => {
    const held = holdStacks();
    const user = await openCase();
    await stackOnSourceIp(user);
    await waitFor(() => expect(held).toHaveLength(1));

    // The order changes while the first answer is held: the first is cancelled, and its answer, released late, is not drawn.
    await user.selectOptions(within(panel()).getByRole("combobox", { name: "Order" }), "commonest");
    await waitFor(() => expect(held).toHaveLength(2));
    await waitFor(() => expect(callsOf("query_cancel").flatMap((c) => (c.args as { queryIds: string[] }).queryIds)).toContain(held[0].queryId));
    await act(async () => held[1].answer(stackChannel()));
    await waitFor(() => expect(lines()).toHaveLength(2));
    await act(async () => held[0].answer(stackGaps()));
    await settle();
    expect(lines()).toHaveLength(2);
    expect(within(table()).queryByRole("button", { name: "null value" })).toBeNull();

    // A new display zone keeps what is drawn, with value clicks off, until the stack asked again in the zone answers.
    await act(async () => {
      await mockCall("display_zone_set", { zone: "America/New_York" });
    });
    await waitFor(() => expect(held).toHaveLength(3));
    expect(stackArgs(2)).toMatchObject({ zone: "America/New_York", order: "commonest", by: ["SourceIp"] });
    expect(status()).toHaveTextContent("the case changed: counting again…");
    expect(lines()).toHaveLength(2);
    expect(within(table()).getByRole("button", { name: "Sysmon" })).toBeDisabled();
    const shown = stackChannel();
    shown.rows[0].first_shown = "2026-01-04 21:15:44.380000";
    await act(async () => held[2].answer(shown));
    await waitFor(() => expect(within(table()).getByRole("button", { name: "Sysmon" })).toBeEnabled());
    expect(within(table()).getByText("2026-01-04 21:15:44.380000")).toBeInTheDocument();
    expect(status()).not.toHaveTextContent("counting again");
  });

  it("hostile_values_render_as_text", async () => {
    // The recorded stack, its text values swapped for the mock's hostile strings, and a refusal in hostile words.
    const hostile = [HOSTILE.html, HOSTILE.bidi, HOSTILE.bell, HOSTILE.joiner, HOSTILE.formula, HOSTILE.long];
    const gaps = stackGaps();
    overrideCommand("stack", () =>
      Promise.resolve({ ...gaps, rows: hostile.map((v, i) => ({ ...gaps.rows[5], key: `${i}`.padStart(64, "0"), values: [v], kinds: ["text" as const] })) }),
    );
    const user = await openCase();
    await stackOnSourceIp(user);
    await waitFor(() => expect(lines()).toHaveLength(hostile.length));
    expect(table().querySelector("img")).toBeNull();
    for (const v of hostile) expect(within(table()).getByRole("button", { name: displaySafe(v) })).toHaveTextContent(displaySafe(v));
    expect(table().textContent).not.toContain("‮");
    expect(table().textContent).not.toContain("");
    overrideCommand("stack", () => Promise.reject({ code: "invalid", message: HOSTILE.bidi }));
    await user.selectOptions(within(panel()).getByRole("combobox", { name: "Order" }), "commonest");
    expect(await within(panel()).findByRole("alert")).toHaveTextContent(displaySafe(HOSTILE.bidi));
  });
});
