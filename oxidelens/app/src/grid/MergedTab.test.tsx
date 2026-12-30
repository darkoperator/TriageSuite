import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { caseOpen, caseSummary, settingsGet } from "../api";
import type { MergedView } from "../contract/generated/MergedView";
import { ShellCtx, type ShellContext } from "../shell/context";
import type { Tab } from "../shell/tabs";
import { callsOf, overrideCommand } from "../test/backend";
import { MergedTab } from "./MergedTab";
import { selectAllBlock } from "./selection";

const item = (id: number): MergedView => ({
  row: { row_id: id, relation: "mock_events", time: "2026-01-05 02:13:58", time_semantics: "unknown", host: "WS01", summary: `row ${id}`, mark: null, derived: false },
  display_time: null,
});
/** The merged list holds `n` rows, ids 1..n. */
const listing = (n: number, truncated = false, leftOut: string[] = []) =>
  overrideCommand("merged_page", () => ({ items: Array.from({ length: n }, (_, i) => item(i + 1)), truncated, left_out: leftOut }));

async function mount(n: number, truncated = false, leftOut: string[] = []) {
  listing(n, truncated, leftOut);
  return mountListed(n);
}

/** Mounts the tab over the `merged_page` answer in place, which has `n` rows. */
async function mountListed(n: number) {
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
const bar = () => screen.queryByRole("toolbar", { name: "Selection" });
const table = () => document.querySelector("table.merged-table") as HTMLTableElement;
const mergedCss = readFileSync("src/grid/merged.css", "utf8");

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
    // The header cells under the bar are inert; the select-all cell, left of the bar, is not.
    const time = screen.getByRole("columnheader", { name: "Time" });
    expect(time).toHaveAttribute("inert");
    expect(all().closest("[inert]")).toBeNull();
    fireEvent.keyDown(box(2), { key: "Escape" });
    expect(checkedIds()).toEqual([]);
    expect(time).not.toHaveAttribute("inert");
  });

  it("merged_select_all_stays_in_reach_under_the_bar", async () => {
    const { user } = await mount(5);
    await user.click(box(2));
    await user.click(box(4));
    expect(bar()).not.toBeNull();
    expect(all()).toBeEnabled();
    expect(all().closest("[inert]")).toBeNull();
    await user.click(all());
    expect(checkedIds()).toEqual([1, 2, 3, 4, 5]);
    expect(bar()).toHaveTextContent("5 selected");
    // jsdom does no layout: the bar starts right of the checkbox column, by the measured width or the column's own.
    expect(mergedCss).toMatch(/\.merged-bar \.selection-bar\s*\{[^}]*left:\s*var\(--merged-check-w,\s*34px\)/);
  });

  it("merged_escape_on_a_bar_button_clears_the_selection", async () => {
    const { user } = await mount(4);
    await user.click(box(1));
    await user.click(box(3));
    within(bar()!).getByRole("button", { name: "Mark Suspicious (S)" }).focus();
    await user.keyboard("{Escape}");
    expect(checkedIds()).toEqual([]);
    expect(bar()).toBeNull();
    expect(markCalls()).toEqual([]);
    expect(document.activeElement).toBe(table());
  });

  it("merged_focus_returns_to_the_table_after_a_bar_action", async () => {
    const { user } = await mount(4);
    await user.click(box(1));
    await user.click(box(3));
    for (const [name, key] of [["Mark Malicious (X)", "s"], ["Mark Suspicious (S)", "u"], ["Clear mark (U)", "x"]] as const) {
      const calls = callsOf("mark_set").length + callsOf("mark_clear").length;
      await user.click(within(bar()!).getByRole("button", { name }));
      expect(document.activeElement).toBe(table());
      // The next key acts at once, on the same rows.
      await user.keyboard(key);
      await waitFor(() => expect(callsOf("mark_set").length + callsOf("mark_clear").length).toBe(calls + 2));
    }
    expect(markCalls().at(-1)).toEqual({ rows: [1, 3], kind: "malicious" });
    expect(checkedIds()).toEqual([1, 3]);
  });

  it("the all hits tab lists left out relations", async () => {
    await mount(1, false, ["evtxtriage_events", "mock_events"]);
    const list = await screen.findByRole("list", { name: "Left out of all hits" });
    expect(within(list).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "evtxtriage_events not included: found in more than 1,000,000 rows. Break it down to include it.",
      "mock_events not included: found in more than 1,000,000 rows. Break it down to include it.",
    ]);
  });

  it("a merged tab that left nothing out lists nothing", async () => {
    await mount(2);
    expect(screen.queryByRole("list", { name: "Left out of all hits" })).toBeNull();
  });

  it("merged_has_no_context_menu", async () => {
    await mount(3);
    fireEvent.contextMenu(screen.getByText("row 1"));
    expect(screen.queryByRole("menu")).toBeNull();
  });
});

describe("rows from a trace", () => {
  it("a_row_from_a_trace_says_so_in_words_and_an_event_does_not", async () => {
    overrideCommand("merged_page", () => {
      const [event, action] = [item(1), item(2)];
      action.row = { ...action.row, relation: "trace_actions", derived: true };
      return { items: [event, action], truncated: false, left_out: [] };
    });
    await mountListed(2);
    const row = (id: number) => box(id).closest("tr")!;
    expect(within(row(2)).getByText("from a trace")).toBeInTheDocument();
    expect(within(row(2)).getByRole("cell", { name: "trace_actions from a trace" })).toBeInTheDocument();
    expect(within(row(1)).queryByText("from a trace")).toBeNull();
  });

  // The column cuts a long summary, and with it the link it ends with.
  it("a_row_tied_by_time_alone_has_the_mark_beside_its_dataset", async () => {
    overrideCommand("merged_page", () => {
      const items = ["x · time_only", "x · exact", "x · time_only"].map((summary, i) => {
        const it = item(i + 1);
        it.row = { ...it.row, relation: "trace_actions", derived: i < 2, summary };
        return it;
      });
      return { items, truncated: false, left_out: [] };
    });
    await mountListed(3);
    const mark = (id: number) => box(id).closest("tr")!.querySelector(".time-only");
    expect(mark(1)).toHaveTextContent("◷ time only");
    expect(mark(2)).toBeNull();
    expect(mark(3)).toBeNull();
  });
});
