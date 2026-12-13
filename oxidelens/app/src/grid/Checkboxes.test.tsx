// The checkbox column and the header's select-all. The checkboxes read and write the grid's one `Selection`; the
// status line's "N selected" is the readout. Against the mock backend, through the real `api.ts`.
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState, type ReactNode } from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { caseOpen, caseSummary, settingsGet } from "../api";
import type { GridCounts } from "../contract/generated/GridCounts";
import type { GridState } from "../contract/generated/GridState";
import { mockCall } from "../mock/backend";
import { ShellCtx, type ShellContext } from "../shell/context";
import type { Tab } from "../shell/tabs";
import { callsOf, overrideCommand } from "../test/backend";
import Grid from "./Grid";

vi.mock("./measure", () => ({ measureText: vi.fn(() => 50) }));

beforeEach(() => {
  Object.defineProperty(HTMLElement.prototype, "offsetHeight", { configurable: true, get: () => 440 });
  Object.defineProperty(HTMLElement.prototype, "offsetWidth", { configurable: true, get: () => 1200 });
});
afterEach(() => vi.restoreAllMocks());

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
  const { rerender } = render(<Host ctx={ctx} />);
  await waitFor(() => expect(dataRows().length).toBeGreaterThan(10));
  await waitFor(() => expect(cellOf(0, "Level").textContent).not.toBe(""));
  await waitFor(() => expect(status()).toMatch(/ selected/));
  /** A write elsewhere in the case: the grid re-reads its rows and counts under the same state. */
  const caseChanged = (generation: number) => rerender(<Host ctx={{ ...ctx, change: { generation, kinds: ["marks"] } }} />);
  return { user: userEvent.setup(), caseChanged };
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
const lastState = (): GridState => (callsOf("grid_page").at(-1)!.args as { state: GridState }).state;
const idsAt = (from: number, to: number) =>
  mockCall<number[]>("grid_row_ids", { queryId: "t", slot: "t", state: lastState(), ranges: [[from, to]] });
const rowsOf = (cmd: string) => callsOf(cmd).map((c) => (c.args as { rows: number[] }).rows);
const settle = () => act(() => new Promise((r) => setTimeout(r, 30)));
/** The matching row count from the status line ("N of M rows"). */
const matching = () => Number(/^([\d,]+) of /.exec(status())![1].replace(/,/g, ""));

/** Pretend the filter matches `rows` rows, whatever it is. */
function countsAre(rows: number) {
  overrideCommand("grid_counts", async (args) => ({ ...(await mockCall<GridCounts>("grid_counts", args)), rows }));
}

describe("checkbox column", () => {
  it("a_row_checkbox_toggles_that_row_only", async () => {
    const { user } = await mount();
    expect(checked()).toEqual([]);
    await user.click(checkOf(3));
    expect(checked()).toEqual([3]);
    expect(rowOf(3)).toHaveAttribute("aria-selected", "true");
    expect(checkOf(3)).toHaveAttribute("aria-checked", "true");
    expect(status()).toMatch(/· 1 selected ·/);
    // Like Ctrl+click: a second box adds its row, and a checked box takes only its own row out.
    await user.click(checkOf(5));
    expect(checked()).toEqual([3, 5]);
    await user.click(checkOf(3));
    expect(checked()).toEqual([5]);
    expect(rowOf(3)).toHaveAttribute("aria-selected", "false");
    expect(status()).toMatch(/· 1 selected ·/);
  });

  it("shift_clicking_a_checkbox_adds_a_range", async () => {
    const { user } = await mount();
    await user.click(checkOf(1));
    await user.click(checkOf(4));
    await user.keyboard("{Shift>}");
    await user.click(checkOf(7));
    await user.keyboard("{/Shift}");
    // The range from the anchor (4) is added; the earlier check on row 1 stays.
    expect(checked()).toEqual([1, 4, 5, 6, 7]);
    expect(status()).toMatch(/· 5 selected ·/);
    // Shift+click on a cell still replaces the selection.
    await user.keyboard("{Shift>}");
    await user.click(cellOf(9, "Level"));
    await user.keyboard("{/Shift}");
    expect(checked()).toEqual([7, 8, 9]);
  });

  it("the_header_checkbox_selects_every_filtered_row", async () => {
    const { user } = await mount();
    const total = matching();
    fireEvent.contextMenu(cellOf(0, "Level"));
    await user.click(await screen.findByRole("menuitem", { name: "Filter in" }));
    await waitFor(() => expect(lastState().chips).toHaveLength(1));
    await waitFor(() => expect(matching()).toBeLessThan(total));
    const n = matching();
    expect(n).toBeGreaterThan(1);
    await user.click(selectAllBox());
    expect(status()).toContain(`· ${n.toLocaleString("en-US")} selected ·`);
    expect(selectAllBox().checked).toBe(true);
    expect(selectAllBox().indeterminate).toBe(false);
    for (const r of dataRows()) expect(within(r).getByRole("checkbox")).toHaveAttribute("aria-checked", "true");
    // Checked, a click clears the selection.
    await user.click(selectAllBox());
    expect(status()).toMatch(/· 0 selected ·/);
    expect(checked()).toEqual([]);
    expect(selectAllBox().checked).toBe(false);
  });

  it("the_header_checkbox_is_indeterminate_when_some_are_checked", async () => {
    const { user } = await mount();
    expect(selectAllBox().indeterminate).toBe(false);
    expect(selectAllBox().checked).toBe(false);
    await user.click(checkOf(2));
    expect(selectAllBox().indeterminate).toBe(true);
    expect(selectAllBox().checked).toBe(false);
    // From some, a click selects every matching row.
    await user.click(selectAllBox());
    expect(selectAllBox().indeterminate).toBe(false);
    expect(selectAllBox().checked).toBe(true);
    expect(status()).toContain(`· ${matching().toLocaleString("en-US")} selected ·`);
  });

  it("the_header_checkbox_is_disabled_past_10000_with_the_count", async () => {
    countsAre(10_001);
    await mount();
    await waitFor(() => expect(matching()).toBe(10_001));
    const box = selectAllBox();
    expect(box).toBeDisabled();
    expect(box).toHaveAttribute("title", "Filter to 10,000 rows or fewer to select all (10,001 match)");
    expect(box.closest("[role='columnheader']")).toHaveAttribute("title", "Filter to 10,000 rows or fewer to select all (10,001 match)");
    fireEvent.click(box);
    expect(status()).toMatch(/· 0 selected ·/);
  });

  it("exactly_10000_matching_rows_can_all_be_selected", async () => {
    countsAre(10_000);
    const { user } = await mount();
    await waitFor(() => expect(matching()).toBe(10_000));
    expect(selectAllBox()).toBeEnabled();
    expect(selectAllBox()).not.toHaveAttribute("title");
    await user.click(selectAllBox());
    expect(status()).toMatch(/· 10,000 selected ·/);
    expect(selectAllBox().checked).toBe(true);
  });

  it("the_header_checkbox_waits_while_a_refresh_recounts", async () => {
    const { user, caseChanged } = await mount();
    expect(selectAllBox()).toBeEnabled();
    // The re-count after a write is held back: the count drawn meanwhile is from before the write.
    let release: () => Promise<void> = async () => {};
    overrideCommand(
      "grid_counts",
      (args) =>
        new Promise<GridCounts>((resolve) => {
          release = async () => resolve({ ...(await mockCall<GridCounts>("grid_counts", args)), rows: 3 });
        }),
    );
    caseChanged(1);
    await waitFor(() => expect(selectAllBox()).toBeDisabled());
    expect(selectAllBox()).toHaveAttribute("title", "Counting the matching rows…");
    fireEvent.click(selectAllBox());
    expect(status()).toMatch(/· 0 selected ·/);
    // The new count arrives: select-all acts on it.
    await act(() => release());
    await waitFor(() => expect(selectAllBox()).toBeEnabled());
    expect(selectAllBox()).not.toHaveAttribute("title");
    await user.click(selectAllBox());
    expect(status()).toMatch(/^3 of [\d,]+ rows · 3 selected ·/);
  });

  it("select_all_after_a_refresh_never_takes_ids_from_rows_still_stale", async () => {
    // Codex review: after a write the new count can arrive before the re-read pages. Select-all is enabled then, and its
    // ids must come from the case as it is now, not from the pages drawn from before the write.
    const { user, caseChanged } = await mount();
    overrideCommand("grid_counts", async (args) => ({ ...(await mockCall<GridCounts>("grid_counts", args)), rows: 3 }));
    overrideCommand("grid_page", () => new Promise(() => {}));
    overrideCommand("grid_row_ids", async () => [9001, 9002, 9003]);
    caseChanged(1);
    await waitFor(() => expect(status()).toMatch(/^3 of /));
    await waitFor(() => expect(selectAllBox()).toBeEnabled());
    await user.click(selectAllBox());
    await settle();
    await user.click(screen.getByRole("button", { name: "Mark Malicious (X)" }));
    await waitFor(() => expect(rowsOf("mark_set")).toHaveLength(1));
    expect(rowsOf("mark_set")[0]).toEqual([9001, 9002, 9003]);
  });

  it("changing_the_filter_drops_rows_it_excludes", async () => {
    const { user } = await mount();
    // Three rows to check: two share a Level, the third has another, so filtering in the shared Level excludes it.
    const level = (i: number) => cellOf(i, "Level").textContent!;
    const firstRows = Array.from({ length: 12 }, (_, i) => i);
    const kept = firstRows.filter((i) => level(i) === level(0)).slice(0, 2);
    const excluded = firstRows.find((i) => level(i) !== level(0))!;
    expect(kept).toHaveLength(2);
    expect(excluded).toBeDefined();
    const excludedId = (await idsAt(excluded, excluded))[0];
    for (const i of [...kept, excluded].sort((a, b) => a - b)) await user.click(checkOf(i));
    expect(status()).toMatch(/· 3 selected ·/);
    expect(selectAllBox().indeterminate).toBe(true);
    // A chip that leaves the third row out. The grid's rule: any change of its state (a chip, a sort, the columns)
    // clears the selection, because its indexes mean other rows afterwards (`changeState` in Grid.tsx).
    fireEvent.contextMenu(cellOf(kept[0], "Level"));
    await user.click(await screen.findByRole("menuitem", { name: "Filter in" }));
    await waitFor(() => expect(lastState().chips).toHaveLength(1));
    await waitFor(() => expect(cellOf(0, "Level").textContent).toBe(level(kept[0])));
    await settle();
    expect(status()).toMatch(/· 0 selected ·/);
    expect(checked()).toEqual([]);
    expect(selectAllBox().indeterminate).toBe(false);
    expect(selectAllBox().checked).toBe(false);
    // With nothing selected, X acts on the focused row, which is an index into the new filter's rows: the excluded row
    // is not among them, so the flag goes to the row now at that index and never to the excluded one.
    const focusedNow = await idsAt(kept[0], kept[0]);
    await user.keyboard("x");
    await waitFor(() => expect(rowsOf("mark_set")).toHaveLength(1));
    expect(callsOf("mark_set").map((c) => c.args)).toEqual([{ rows: focusedNow, kind: "malicious" }]);
    expect(rowsOf("mark_set").flat()).not.toContain(excludedId);
  });

  it("the_checkbox_column_cannot_be_hidden_sorted_or_filtered", async () => {
    const { user } = await mount();
    const head = screen.getAllByRole("columnheader")[0];
    expect(head).toHaveAccessibleName("Select");
    expect(head).toHaveAttribute("data-fixed", "true");
    // No filter button, no column menu, no sort.
    expect(within(head).queryByRole("button")).toBeNull();
    fireEvent.contextMenu(head);
    expect(screen.queryByRole("menu")).toBeNull();
    const pages = callsOf("grid_page").length;
    await user.click(head);
    await settle();
    expect(head).not.toHaveAttribute("aria-sort");
    expect(lastState().sort).toEqual([]);
    expect(callsOf("grid_page").length).toBe(pages);
    // It is not one of the columns the column manager hides: the relation's columns only.
    expect(lastState().columns ?? []).not.toContain("Select");
  });
});
