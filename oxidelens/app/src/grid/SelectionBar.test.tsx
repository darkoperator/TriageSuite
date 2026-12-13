// The selection bar over the chip bar's row, and the cell menu's mark group. The bar's buttons and the menu's items run
// the row keys (`useRowActions.run`), so they act on exactly the rows X, S and U would. Against the mock backend,
// through the real `api.ts`.
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { readFileSync } from "node:fs";
import { useState, type ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { caseOpen, caseSummary, settingsGet } from "../api";
import type { GridCounts } from "../contract/generated/GridCounts";
import type { GridState } from "../contract/generated/GridState";
import type { MarkState } from "../contract/generated/MarkState";
import type { RowView } from "../contract/generated/RowView";
import { mockCall } from "../mock/backend";
import { ShellCtx, type ShellContext } from "../shell/context";
import type { Tab } from "../shell/tabs";
import { callsOf, overrideCommand } from "../test/backend";
import Grid from "./Grid";
import SelectionBar from "./SelectionBar";

vi.mock("./measure", () => ({ measureText: vi.fn(() => 50) }));

beforeEach(() => {
  Object.defineProperty(HTMLElement.prototype, "offsetHeight", { configurable: true, get: () => 440 });
  Object.defineProperty(HTMLElement.prototype, "offsetWidth", { configurable: true, get: () => 1200 });
});
afterEach(() => vi.restoreAllMocks());

const gridCss = readFileSync("src/grid/grid.css", "utf8");
const events: Tab = { id: "dataset:mock_events", kind: "dataset", relation: "mock_events" };

function Host({ ctx }: { ctx: ShellContext }) {
  const [status, setStatus] = useState<ReactNode>(null);
  return (
    <ShellCtx.Provider value={{ ...ctx, setGridStatus: setStatus }}>
      <div data-testid="status">{status}</div>
      <Grid tab={events} active scrollOffset={0} onScroll={() => {}} />
    </ShellCtx.Provider>
  );
}

async function mount() {
  await caseOpen("/cases/x.duckdb");
  const summary = await caseSummary("t");
  const settings = (await settingsGet()).settings;
  const ctx: ShellContext = {
    summary, settings, change: { generation: 0, kinds: [] }, openDataset: () => {}, openScoped: () => {}, setGridStatus: () => {},
    setRightPane: () => {}, rightPane: null, scroll: { get: () => 0, set: () => {} }, reportError: vi.fn(), saveLayout: vi.fn(), setHistogram: vi.fn(),
    saveColourRules: vi.fn(),
  };
  render(<Host ctx={ctx} />);
  await waitFor(() => expect(dataRows().length).toBeGreaterThan(10));
  await waitFor(() => expect(cellOf(0, "Level").textContent).not.toBe(""));
  await waitFor(() => expect(status()).toMatch(/ selected/));
  return { ctx, user: userEvent.setup() };
}

const dataRows = () => screen.queryAllByRole("row").filter((r) => r.getAttribute("data-row-index") !== null);
const rowOf = (i: number) => dataRows().find((r) => r.getAttribute("data-row-index") === String(i))!;
const header = (name: string) => {
  const h = screen.getAllByRole("columnheader").find((el) => el.querySelector(".col-name")?.textContent === name);
  if (!h) throw new Error(`no header ${name}`);
  return h;
};
const cellOf = (i: number, name: string) => {
  const at = header(name).getAttribute("aria-colindex");
  return within(rowOf(i)).getAllByRole("gridcell").find((c) => c.getAttribute("aria-colindex") === at)!;
};
const checkOf = (i: number) => within(rowOf(i)).getByRole("checkbox");
const checked = () => dataRows().filter((r) => within(r).getByRole("checkbox").getAttribute("aria-checked") === "true").map((r) => Number(r.getAttribute("data-row-index")));
const selectAllBox = () => screen.getByRole("checkbox", { name: "Select all" }) as HTMLInputElement;
const status = () => screen.getByTestId("status").textContent ?? "";
const bar = () => screen.queryByRole("toolbar", { name: "Selection" });
const lastState = (): GridState => (callsOf("grid_page").at(-1)!.args as { state: GridState }).state;
const idsAt = (from: number, to: number) =>
  mockCall<number[]>("grid_row_ids", { queryId: "t", slot: "t", state: lastState(), ranges: [[from, to]] });
const markCalls = (cmd: string) => callsOf(cmd).map((c) => c.args as { rows: number[]; kind?: string });
const markOf = async (rowId: number): Promise<MarkState | null> =>
  (await mockCall<RowView>("row_view", { queryId: "t", slot: "t", rowId, zone: "UTC" })).detail.mark;
const settle = () => act(() => new Promise((r) => setTimeout(r, 30)));

/** Pretend the filter matches `rows` rows, whatever it is. */
function countsAre(rows: number) {
  overrideCommand("grid_counts", async (args) => ({ ...(await mockCall<GridCounts>("grid_counts", args)), rows }));
}

describe("selection bar", () => {
  it("the_bar_appears_with_a_selection_and_hides_without", async () => {
    countsAre(798);
    const { user } = await mount();
    expect(bar()).toBeNull();
    await user.click(selectAllBox());
    expect(within(bar()!).getByText("798 selected")).toBeInTheDocument();
    // Each mark button names its key.
    for (const [name, key] of [["Mark Malicious (X)", "X"], ["Mark Suspicious (S)", "S"], ["Clear mark (U)", "U"]] as const) {
      const button = within(bar()!).getByRole("button", { name });
      expect(button).toHaveAttribute("aria-keyshortcuts", key);
      expect(within(button).getByText(key).tagName).toBe("KBD");
    }
    // ✕ Clear selection empties it, and the bar goes.
    await user.click(within(bar()!).getByRole("button", { name: "Clear selection" }));
    expect(bar()).toBeNull();
    expect(checked()).toEqual([]);
    expect(status()).toMatch(/· 0 selected ·/);
  });

  it("the_bar_alone_draws_nothing_for_fewer_than_two_rows", () => {
    const { rerender } = render(<SelectionBar count={0} onRun={() => {}} onClearSelection={() => {}} />);
    expect(bar()).toBeNull();
    rerender(<SelectionBar count={1} onRun={() => {}} onClearSelection={() => {}} />);
    expect(bar()).toBeNull();
    rerender(<SelectionBar count={12_345} onRun={() => {}} onClearSelection={() => {}} />);
    expect(within(bar()!).getByText("12,345 selected")).toBeInTheDocument();
  });

  it("the_bar_buttons_mark_the_selected_rows", async () => {
    const { user } = await mount();
    // Rows 0 to 2 are unmarked in the mock (its marks are on row ids 5, 7, 12, 41 and 902).
    for (const i of [0, 1, 2]) await user.click(checkOf(i));
    const ids = await idsAt(0, 2);
    for (const id of ids) expect(await markOf(id)).toBeNull();

    await user.click(within(bar()!).getByRole("button", { name: "Mark Malicious (X)" }));
    await waitFor(() => expect(markCalls("mark_set")).toEqual([{ rows: ids, kind: "malicious" }]));
    for (const id of ids) expect(await markOf(id)).toBe("malicious_flagged");

    await user.click(within(bar()!).getByRole("button", { name: "Mark Suspicious (S)" }));
    await waitFor(() => expect(markCalls("mark_set")).toHaveLength(2));
    expect(markCalls("mark_set")[1]).toEqual({ rows: ids });
    for (const id of ids) expect(await markOf(id)).toBe("suspicious");

    await user.click(within(bar()!).getByRole("button", { name: "Clear mark (U)" }));
    await waitFor(() => expect(markCalls("mark_clear")).toEqual([{ rows: ids }]));
    for (const id of ids) expect(await markOf(id)).toBeNull();
    // The selection is still those rows: the bar acts, it does not deselect.
    expect(checked()).toEqual([0, 1, 2]);
  });

  it("the_bar_tag_and_attach_open_their_dialogs", async () => {
    const { user } = await mount();
    await user.click(checkOf(0));
    await user.click(checkOf(1));
    await user.click(within(bar()!).getByRole("button", { name: "Tag…" }));
    const tag = await screen.findByRole("dialog");
    await user.keyboard("{Escape}");
    await waitFor(() => expect(tag).not.toBeInTheDocument());
    await user.click(within(bar()!).getByRole("button", { name: "Attach…" }));
    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    expect(callsOf("entries_list").length).toBeGreaterThan(0); // the attach picker lists the entries to attach to
  });

  it("a_single_click_shows_no_bar", async () => {
    const { user } = await mount();
    // A plain click selects one row: ordinary browsing, so the chip bar stays in view.
    await user.click(cellOf(2, "Level"));
    expect(status()).toMatch(/· 1 selected ·/);
    expect(bar()).toBeNull();
    expect(screen.getByRole("region", { name: "Filters" }).closest("[inert]")).toBeNull();
    // A second row (Ctrl+click) is a batch: the bar comes.
    await user.keyboard("{Control>}");
    await user.click(cellOf(4, "Level"));
    await user.keyboard("{/Control}");
    expect(within(bar()!).getByText("2 selected")).toBeInTheDocument();
  });

  it("esc_in_the_grid_clears_the_selection", async () => {
    const { user } = await mount();
    for (const i of [0, 1, 2]) await user.click(checkOf(i));
    expect(bar()).not.toBeNull();
    screen.getByRole("grid", { name: "Rows" }).focus();
    await user.keyboard("{Escape}");
    expect(checked()).toEqual([]);
    expect(bar()).toBeNull();
    expect(status()).toMatch(/· 0 selected ·/);
    // Esc in a text field (the filter row) is the field's: the selection stays.
    for (const i of [0, 1]) await user.click(checkOf(i));
    const field = screen.getAllByRole("textbox").find((t) => t.closest("[role='grid']") !== null)!;
    field.focus();
    await user.keyboard("{Escape}");
    expect(checked()).toEqual([0, 1]);
  });

  it("esc_on_a_bar_button_clears_the_selection", async () => {
    const { user } = await mount();
    for (const i of [0, 1, 2]) await user.click(checkOf(i));
    within(bar()!).getByRole("button", { name: "Mark Malicious (X)" }).focus();
    await user.keyboard("{Escape}");
    expect(checked()).toEqual([]);
    expect(bar()).toBeNull();
    expect(status()).toMatch(/· 0 selected ·/);
    expect(markCalls("mark_set")).toEqual([]);
    // The focused button went with the bar: focus is back on the grid.
    expect(document.activeElement).toBe(screen.getByRole("grid", { name: "Rows" }));
  });

  it("focus_returns_to_the_grid_after_a_bar_action", async () => {
    const { user } = await mount();
    for (const i of [0, 1, 2]) await user.click(checkOf(i));
    const ids = await idsAt(0, 2);
    const grid = screen.getByRole("grid", { name: "Rows" });
    const writes = () => callsOf("mark_set").length + callsOf("mark_clear").length;
    for (const [name, next] of [["Mark Malicious (X)", "s"], ["Mark Suspicious (S)", "u"], ["Clear mark (U)", "x"]] as const) {
      const before = writes();
      await user.click(within(bar()!).getByRole("button", { name }));
      expect(document.activeElement).toBe(grid);
      // The next key acts at once, on the same rows.
      await user.keyboard(next);
      await waitFor(() => expect(writes()).toBe(before + 2));
      await settle();
    }
    expect(markCalls("mark_set").at(-1)).toEqual({ rows: ids, kind: "malicious" });
    expect(checked()).toEqual([0, 1, 2]);
  });

  it("the_chips_are_inert_under_the_bar", async () => {
    const { user } = await mount();
    const chips = () => screen.getByRole("region", { name: "Filters" });
    expect(chips().closest("[inert]")).toBeNull();
    await user.click(checkOf(0));
    await user.click(checkOf(1));
    expect(bar()).not.toBeNull();
    // Covered, the chip bar's controls are out of the tab order and out of reach.
    expect(chips().closest("[inert]")).not.toBeNull();
    expect(bar()!.closest("[inert]")).toBeNull();
    await user.click(within(bar()!).getByRole("button", { name: "Clear selection" }));
    expect(chips().closest("[inert]")).toBeNull();
  });

  it("the_bar_does_not_move_the_rows", async () => {
    const { user } = await mount();
    const scroll = screen.getByTestId("grid-scroll");
    const flowBefore = [...scroll.parentElement!.children].indexOf(scroll);
    const firstBefore = rowOf(0).style.transform;
    await user.click(checkOf(0));
    await user.click(checkOf(1));
    expect(bar()).not.toBeNull();
    // The bar sits in the chip bar's row, overlaying it, and takes no place in the grid's column of its own.
    const row = bar()!.parentElement!;
    expect(within(row).getByRole("region", { name: "Filters" })).toBeInTheDocument();
    expect([...scroll.parentElement!.children].indexOf(scroll)).toBe(flowBefore);
    expect(rowOf(0).style.transform).toBe(firstBefore);
    // jsdom does no layout, so the DOM checks above cannot see a shift: these CSS assertions are the real check. The
    // chip row is the bar's positioning box and the bar is out of flow over it, so the grid keeps its place. It never
    // wraps to grow taller: it scrolls sideways instead.
    expect(gridCss).toMatch(/\.selection-bar\s*\{[^}]*flex-wrap:\s*nowrap[^}]*overflow-x:\s*auto/);
    expect(gridCss).toMatch(/\.chip-row\s*\{[^}]*position:\s*relative/);
    expect(gridCss).toMatch(/\.selection-bar\s*\{[^}]*position:\s*absolute/);
  });
});

describe("cell menu marks", () => {
  it("right_click_in_the_selection_marks_the_selection", async () => {
    const { user } = await mount();
    for (const i of [0, 1, 2]) await user.click(checkOf(i));
    const ids = await idsAt(0, 2);
    fireEvent.contextMenu(cellOf(1, "Level"));
    const menu = await screen.findByRole("menu");
    expect(within(menu).getByRole("separator")).toBeInTheDocument();
    expect(within(menu).getAllByRole("menuitem").map((m) => m.textContent).slice(-3)).toEqual([
      "Mark Malicious (X)", "Mark Suspicious (S)", "Clear mark (U)",
    ]);
    await user.click(within(menu).getByRole("menuitem", { name: "Mark Malicious (X)" }));
    await waitFor(() => expect(markCalls("mark_set")).toEqual([{ rows: ids, kind: "malicious" }]));
    expect(checked()).toEqual([0, 1, 2]);
    for (const id of ids) expect(await markOf(id)).toBe("malicious_flagged");
  });

  it("right_click_outside_the_selection_selects_that_row_first", async () => {
    const { user } = await mount();
    await user.click(checkOf(0));
    await user.click(checkOf(1));
    const [id] = await idsAt(3, 3);
    fireEvent.contextMenu(cellOf(3, "Level"));
    await user.click(within(await screen.findByRole("menu")).getByRole("menuitem", { name: "Mark Suspicious (S)" }));
    await waitFor(() => expect(markCalls("mark_set")).toEqual([{ rows: [id] }]));
    await settle();
    expect(checked()).toEqual([3]);
    expect(await markOf(id)).toBe("suspicious");
    // Clear mark on the same row, now the selection.
    fireEvent.contextMenu(cellOf(3, "Level"));
    await user.click(within(await screen.findByRole("menu")).getByRole("menuitem", { name: "Clear mark (U)" }));
    await waitFor(() => expect(markCalls("mark_clear")).toEqual([{ rows: [id] }]));
    expect(await markOf(id)).toBeNull();
  });
});
