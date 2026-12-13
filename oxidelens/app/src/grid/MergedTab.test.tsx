import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";
import { caseOpen, caseSummary, settingsGet } from "../api";
import type { MergedView } from "../contract/generated/MergedView";
import { ShellCtx, type ShellContext } from "../shell/context";
import type { Tab } from "../shell/tabs";
import { callsOf, overrideCommand } from "../test/backend";
import { MergedTab } from "./MergedTab";
import { selectAllBlock } from "./selection";

const item = (id: number): MergedView => ({
  row: { row_id: id, relation: "mock_events", time: "2026-01-05 02:13:58", time_semantics: "unknown", host: "WS01", summary: `row ${id}`, mark: null },
  display_time: null,
});
/** The merged list holds `n` rows, ids 1..n. */
const listing = (n: number, truncated = false) => overrideCommand("merged_page", () => ({ items: Array.from({ length: n }, (_, i) => item(i + 1)), truncated }));

async function mount(n: number, truncated = false) {
  listing(n, truncated);
  await caseOpen("/cases/x.duckdb");
  const summary = await caseSummary("t");
  const settings = (await settingsGet()).settings;
  const report = vi.fn();
  const reportNote = vi.fn();
  const ctx: ShellContext = {
    summary, settings, change: { generation: 0, kinds: [] }, openDataset: () => {}, openScoped: () => {}, openRow: () => {}, setGridStatus: () => {},
    setRightPane: () => {}, rightPane: null, scroll: { get: () => 0, set: () => {} }, reportError: report, reportNote, saveLayout: vi.fn(),
    setHistogram: vi.fn(), saveColourRules: vi.fn(),
  };
  const tab: Tab = { id: "m", kind: "merged", relation: null, title: "t", merged: { source: { marked: { marks: ["suspicious"] } } } };
  render(
    <ShellCtx.Provider value={ctx}>
      <MergedTab tab={tab} active />
    </ShellCtx.Provider>,
  );
  // Not `getAllByRole`: a list of 10,001 rows makes its accessibility walk the slowest part of the test.
  await waitFor(() => expect(document.querySelectorAll("tbody tr").length).toBe(n));
  return { user: userEvent.setup(), report, reportNote };
}

const all = () => screen.getByLabelText("Select all") as HTMLInputElement;
const box = (id: number) => screen.getByRole("checkbox", { name: `Select row ${id}` }) as HTMLInputElement;
const checkedIds = () => screen.getAllByRole("checkbox", { name: /^Select row / }).filter((c) => (c as HTMLInputElement).checked).map((c) => Number(c.getAttribute("data-row-id")));
const markCalls = () => callsOf("mark_set").map((c) => c.args);

describe("merged tab selection", () => {
  it("merged_header_checkbox_selects_every_row", async () => {
    const { user } = await mount(5);
    expect(all().checked).toBe(false);
    await user.click(box(2));
    expect(all().indeterminate).toBe(true);
    await user.click(all());
    expect(checkedIds()).toEqual([1, 2, 3, 4, 5]);
    expect(all().checked).toBe(true);
    expect(all().indeterminate).toBe(false);
    await user.click(all());
    expect(checkedIds()).toEqual([]);
    expect(all().checked).toBe(false);
  });

  it("merged_header_checkbox_is_disabled_past_10000", () => {
    expect(selectAllBlock(10_000, false)).toBeNull();
    expect(selectAllBlock(10_001, false)).toBe("Filter to 10,000 rows or fewer to select all (10,001 match)");
  });

  it("merged_header_checkbox_is_disabled_while_the_list_is_truncated", async () => {
    expect(selectAllBlock(3, true)).toBe("Load every row to select all (3 loaded so far)");
    await mount(3, true);
    const tip = "Load every row to select all (3 loaded so far)";
    expect(all()).toBeDisabled();
    expect(all()).toHaveAttribute("title", tip);
    expect(all().closest("th")).toHaveAttribute("title", tip);
  });

  it("merged_shift_click_adds_a_range", async () => {
    const { user } = await mount(8);
    await user.click(box(1));
    await user.click(box(5));
    await user.keyboard("{Shift>}");
    await user.click(box(7));
    await user.keyboard("{/Shift}");
    // The anchor is the last plain click (row 5): 5..7 is added and rows 1 and 5 stay.
    expect(checkedIds()).toEqual([1, 5, 6, 7]);
  });

  it("merged_bar_marks_the_checked_rows", async () => {
    const { user } = await mount(5);
    await user.click(box(2));
    expect(screen.queryByRole("toolbar", { name: "Selection" })).toBeNull();
    await user.click(box(4));
    const bar = screen.getByRole("toolbar", { name: "Selection" });
    expect(bar).toHaveTextContent("2 selected");
    await user.click(within(bar).getByRole("button", { name: "Mark Malicious (X)" }));
    await waitFor(() => expect(markCalls()).toEqual([{ rows: [2, 4], kind: "malicious" }]));
    await user.click(within(bar).getByRole("button", { name: "Mark Suspicious (S)" }));
    await waitFor(() => expect(markCalls()).toHaveLength(2));
    expect(markCalls()[1]).toEqual({ rows: [2, 4] });
    await user.click(within(bar).getByRole("button", { name: "Clear mark (U)" }));
    await waitFor(() => expect(callsOf("mark_clear")).toHaveLength(1));
    expect(callsOf("mark_clear")[0].args).toEqual({ rows: [2, 4] });
    await user.click(within(bar).getByRole("button", { name: /Clear selection/ }));
    expect(checkedIds()).toEqual([]);
    expect(screen.queryByRole("toolbar", { name: "Selection" })).toBeNull();
  });

  it("merged_escape_clears_the_selection_and_the_bar_covers_the_header_inertly", async () => {
    const { user } = await mount(4);
    await user.click(box(1));
    await user.click(box(2));
    expect(all().closest("thead")).toHaveAttribute("inert");
    fireEvent.keyDown(box(2), { key: "Escape" });
    expect(checkedIds()).toEqual([]);
    expect(all().closest("thead")).not.toHaveAttribute("inert");
  });

  it("merged_has_no_context_menu", async () => {
    await mount(3);
    fireEvent.contextMenu(screen.getByText("row 1"));
    expect(screen.queryByRole("menu")).toBeNull();
  });
});
