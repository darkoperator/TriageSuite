import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import type { ReactNode } from "react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { caseOpen, caseSummary, settingsGet, settingsUpdate } from "../api";
import type { CaseSummary } from "../contract/generated/CaseSummary";
import type { GridPage } from "../contract/generated/GridPage";
import type { GridState } from "../contract/generated/GridState";
import { HOSTILE } from "../mock/generated";
import { mockCall, setMockRecorded } from "../mock/backend";
import { FIXTURES } from "../test/fixtures";
import { callsOf, overrideCommand } from "../test/backend";
import { ShellCtx, type ShellContext } from "../shell/context";
import { initialTabs, openFromList, type Tab } from "../shell/tabs";
import { traceRelation } from "../test/traces";
import { displaySafe } from "../text";
import * as copy from "./copy";
import Grid from "./Grid";
import { initialGridState } from "./gridState";

vi.mock("./copy", async (orig) => ({ ...(await orig<typeof import("./copy")>()), writeClipboard: vi.fn(async () => {}) }));

// jsdom has no layout: every element is 1200 x 440, and scrollTop is kept per element so a test can scroll.
const scrollTops = new WeakMap<Element, number>();
beforeEach(() => {
  Object.defineProperty(HTMLElement.prototype, "offsetHeight", { configurable: true, get: () => 440 });
  Object.defineProperty(HTMLElement.prototype, "offsetWidth", { configurable: true, get: () => 1200 });
  Object.defineProperty(HTMLElement.prototype, "scrollTop", {
    configurable: true,
    get() {
      return scrollTops.get(this) ?? 0;
    },
    set(v: number) {
      scrollTops.set(this, v);
      queueMicrotask(() => (this as HTMLElement).dispatchEvent(new Event("scroll"))); // as a browser does
    },
  });
  vi.mocked(copy.writeClipboard).mockClear();
});
afterEach(() => vi.restoreAllMocks());

const events: Tab = { id: "dataset:mock_events", kind: "dataset", relation: "mock_events" };
const hayabusa: Tab = { id: "dataset:mock_hayabusa", kind: "dataset", relation: "mock_hayabusa" };

async function mount(tab: Tab = events, scrollOffset = 0) {
  await caseOpen("/cases/x.duckdb");
  const summary: CaseSummary = await caseSummary("t");
  const settings = (await settingsGet()).settings;
  const status = vi.fn();
  const ctx: ShellContext = {
    summary, settings, change: { generation: 0, kinds: [] }, openDataset: () => {}, openScoped: () => {}, setGridStatus: status,
    setRightPane: () => {}, rightPane: null, scroll: { get: () => 0, set: () => {} }, reportError: vi.fn(), saveLayout: vi.fn(), setHistogram: vi.fn(), saveColourRules: vi.fn(),
  };
  const onScroll = vi.fn();
  const utils = render(
    <ShellCtx.Provider value={ctx}>
      <Grid tab={tab} active scrollOffset={scrollOffset} onScroll={onScroll} />
    </ShellCtx.Provider>,
  );
  await waitFor(() => expect(screen.getAllByRole("columnheader").length).toBeGreaterThan(1));
  await waitFor(() => expect(dataRows().length).toBeGreaterThan(0));
  return { ...utils, status, onScroll, ctx, user: userEvent.setup() };
}

/** The status line as text: the grid hands the shell a node (its "N hidden" is a button). */
const statusText = (status: ReturnType<typeof vi.fn>): string => {
  const node = status.mock.calls.at(-1)?.[0] as ReactNode;
  if (node === null || node === undefined) return "";
  const { container, unmount } = render(<>{node}</>);
  const text = container.textContent ?? "";
  unmount();
  return text;
};

const scroller = () => screen.getByTestId("grid-scroll");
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
/** The ids of `relation`'s rows, in the order it opens in. */
const rowIds = async (relation: string): Promise<number[]> => {
  const page = await mockCall<GridPage>("grid_page", {
    queryId: "t", slot: "t", state: initialGridState(relation), limit: 200, offset: 0, options: { zone: "UTC", rules: [] },
  });
  return page.row_ids;
};
const lastState = (): GridState => (callsOf("grid_page").at(-1)!.args as { state: GridState }).state;

/**
 * Waits for the status line to hold `text`. Polled, not `waitFor`: `statusText` renders, and a render inside a failing
 * `waitFor` wakes it again for ever (and prints a DOM too large after a long scroll).
 */
async function untilStatus(status: ReturnType<typeof vi.fn>, text: string) {
  let shown = "";
  for (let i = 0; i < 60 && !shown.includes(text); i++) {
    await act(() => new Promise((r) => setTimeout(r, 50)));
    shown = statusText(status);
  }
  expect(shown).toContain(text);
}

async function scrollToRow(row: number) {
  scrollTops.set(scroller(), row * 22);
  await act(async () => {
    fireEvent.scroll(scroller());
  });
}

describe("grid", () => {
  it("renders_a_window_not_every_row", async () => {
    await mount();
    const rows = dataRows();
    expect(rows.length).toBeGreaterThan(10);
    expect(rows.length).toBeLessThan(80);
    expect(scroller().querySelectorAll("[data-row-index]").length).toBeLessThan(80);
  });

  // Found loading an EDR's CSV export with a long file name: a dataset tab's slots hold its relation's name
  // (`tab:dataset:<relation>:page:0`), and the app refused every one over 64 characters, so the tab drew nothing.
  it("a_dataset_with_a_long_name_renders_its_rows", async () => {
    const recorded = FIXTURES.overview_relations();
    const name = `edr_export_detections_${"x".repeat(180)}`;
    setMockRecorded([{ ...recorded[0], info: { ...recorded[0].info, name } }, ...recorded.slice(1)]);
    await mount({ id: `dataset:${name}`, kind: "dataset", relation: name });
    expect(dataRows().length).toBe(recorded[0].rows.length);
    const slot = (callsOf("grid_page")[0].args as { slot: string }).slot;
    expect(slot.length).toBeGreaterThan(200);
  });

  it("scrolling_fetches_blocks_and_drops_far_ones", async () => {
    await mount();
    const offsets = () => callsOf("grid_page").map((c) => (c.args as { offset: number }).offset);
    expect(offsets()).toEqual([0]);
    for (const a of callsOf("grid_page")) {
      const args = a.args as { limit: number; slot: string; offset: number };
      expect(args.limit).toBe(200);
      expect(args.slot).toBe(`tab:dataset:mock_events:page:${args.offset}`);
    }
    // Walk down the whole table, one block at a time: 25 blocks, at most 12 kept.
    for (let b = 1; b < 25; b++) {
      await scrollToRow(b * 200 + 5);
      await waitFor(() => expect(offsets()).toContain(b * 200));
    }
    expect(offsets().every((o) => o % 200 === 0)).toBe(true);
    await waitFor(() => expect(dataRows().length).toBeGreaterThan(0));
    const before = offsets().filter((o) => o === 0).length;
    await scrollToRow(0); // block 0 was dropped long ago: it comes again
    await waitFor(() => expect(offsets().filter((o) => o === 0).length).toBe(before + 1));
    // A block still near stays cached: scrolling a little does not refetch it.
    await waitFor(() => expect(dataRows().length).toBeGreaterThan(0));
    const n = callsOf("grid_page").length;
    await scrollToRow(30);
    await act(() => new Promise((r) => setTimeout(r, 60)));
    expect(callsOf("grid_page").length).toBe(n);
  });

  it("shift_click_adds_secondary_sort", async () => {
    await mount();
    fireEvent.click(header("Channel"));
    await waitFor(() => expect(lastState().sort).toEqual([{ column: "Channel", descending: false }]));
    fireEvent.click(header("Channel"));
    await waitFor(() => expect(lastState().sort).toEqual([{ column: "Channel", descending: true }]));
    fireEvent.click(header("Channel"));
    await waitFor(() => expect(lastState().sort).toEqual([]));
    fireEvent.click(header("Channel"));
    await waitFor(() => expect(lastState().sort).toHaveLength(1));
    fireEvent.click(header("Level"), { shiftKey: true });
    await waitFor(() =>
      expect(lastState().sort).toEqual([
        { column: "Channel", descending: false },
        { column: "Level", descending: false },
      ]),
    );
    await waitFor(() => expect(header("Level")).toHaveAttribute("aria-sort", "ascending"));
    expect(header("Channel")).toHaveAttribute("aria-sort", "ascending");
  });

  it("a_focused_sort_header_sorts_on_enter_and_space", async () => {
    const { user } = await mount();
    const cells = screen.getAllByRole("columnheader").filter((h) => h.querySelector(".col-name"));
    const first = cells[0].querySelector(".col-name")!.textContent!;
    // Tab only: the header row is reached by keyboard, with no programmatic focus.
    for (let i = 0; i < 60 && document.activeElement !== cells[0]; i++) await user.tab();
    expect(document.activeElement).toBe(cells[0]);
    await user.keyboard("{Enter}");
    await waitFor(() => expect(lastState().sort).toEqual([{ column: first, descending: false }]));
    await user.keyboard(" ");
    await waitFor(() => expect(lastState().sort).toEqual([{ column: first, descending: true }]));
  });

  it("checkbox_and_mark_columns_are_first_and_fixed", async () => {
    await mount();
    const heads = screen.getAllByRole("columnheader");
    // the checkbox and mark columns and the 37 shown columns (three metadata columns are hidden by default)
    expect(heads).toHaveLength(39);
    expect(heads[0]).toHaveAttribute("data-fixed", "true");
    expect(heads[0]).toHaveAccessibleName("Select");
    expect(heads[1]).toHaveAttribute("data-fixed", "true");
    expect(heads[1]).toHaveAccessibleName("Mark");
    expect(within(rowOf(4)).getByLabelText("suspicious")).toBeInTheDocument(); // row id 5 is marked
    expect(within(rowOf(0)).queryByLabelText("suspicious")).toBeNull();
  });

  it("failed_and_clipped_cells_are_marked", async () => {
    overrideCommand("grid_page", async (args) => {
      const page = (await mockCall("grid_page", args)) as GridPage;
      const i = page.columns.findIndex((c) => c.name === "EventId");
      page.cells[0][i] = { text: "12x", display: null, failed: true, clipped: false, ioc: false, hl: false };
      return page;
    });
    await mount();
    const failed = within(rowOf(0)).getByText("12x");
    expect(failed).toHaveAttribute("title", "did not convert");
    expect(failed.className).toContain("cell-failed");
    // Row index 6 holds the 5,000 character value, which the engine clipped to 2,000.
    const clipped = cellOf(rowOf(6), "Message").querySelector("[data-clipped]")!;
    expect(clipped.textContent!.startsWith("LONG-")).toBe(true);
    expect(clipped.textContent!.endsWith("…")).toBe(true);
    // The unknown-zone time column carries the ?tz badge.
    expect(header("LocalTime").textContent).toContain("?tz");
    expect(header("TimeCreated").textContent).not.toContain("?tz");
  });

  it("copy_cell_and_rows_use_stored_text", async () => {
    overrideCommand("grid_page", async (args) => {
      const page = (await mockCall("grid_page", args)) as GridPage;
      const i = page.columns.findIndex((c) => c.name === "TimeCreated");
      page.cells[0][i] = { text: "2026-01-05T02:13:58.2040000Z", display: "2026-01-05 02:13:58.2040000", failed: false, clipped: false, ioc: false, hl: false };
      return page;
    });
    const { user } = await mount();
    const cell = cellOf(rowOf(0), "TimeCreated");
    expect(cell).toHaveTextContent("2026-01-05 02:13:58.2040000");
    await user.click(cell);
    await user.keyboard("{Control>}c{/Control}");
    await waitFor(() => expect(copy.writeClipboard).toHaveBeenCalledWith("2026-01-05T02:13:58.2040000Z"));

    await user.keyboard("{Control>}{Shift>}c{/Shift}{/Control}");
    await waitFor(() => expect(vi.mocked(copy.writeClipboard)).toHaveBeenCalledTimes(2));
    const text = vi.mocked(copy.writeClipboard).mock.calls[1][0];
    const lines = text.split("\n");
    expect(lines).toHaveLength(2);
    const names = lines[0].split("\t");
    expect(names[0]).toBe("_triage_host");
    expect(names).toHaveLength(37);
    const values = lines[1].split("\t");
    expect(values[names.indexOf("TimeCreated")]).toBe("2026-01-05T02:13:58.2040000Z");
    expect(text).not.toContain("2026-01-05 02:13:58");
  });

  it("copy_cell_of_a_clipped_value_fetches_the_whole_text", async () => {
    const { user } = await mount();
    await user.click(cellOf(rowOf(6), "Message"));
    await user.keyboard("{Control>}c{/Control}");
    await waitFor(() => expect(copy.writeClipboard).toHaveBeenCalledWith(HOSTILE.long));
  });

  it("a_state_change_during_a_copys_cell_value_fetch_copies_nothing", async () => {
    overrideCommand("cell_value", async (args) => {
      await new Promise((r) => setTimeout(r, 300));
      return mockCall("cell_value", args);
    });
    const { user, ctx } = await mount();
    await user.click(cellOf(rowOf(6), "Message")); // the clipped 5,000 character value
    await user.keyboard("{Control>}{Shift>}c{/Shift}{/Control}");
    await waitFor(() => expect(callsOf("cell_value").length).toBeGreaterThan(0));
    const valueId = (callsOf("cell_value")[0].args as { queryId: string }).queryId;
    fireEvent.click(header("Channel")); // the view changes while the value is still on its way
    await act(() => new Promise((r) => setTimeout(r, 500)));
    expect(copy.writeClipboard).not.toHaveBeenCalled();
    expect(ctx.reportError).toHaveBeenCalledWith(expect.objectContaining({ message: "the view changed; copy again" }));
    const cancels = callsOf("query_cancel").flatMap((c) => (c.args as { queryIds: string[] }).queryIds);
    expect(cancels).toContain(valueId);
  });

  it("space_opens_split_value", async () => {
    overrideCommand("cell_value", () => ({
      text: "User: Administrator ¦ SrcIP: 203.0.113.7",
      parts: [{ key: "User", value: "Administrator" }, { key: "SrcIP", value: "203.0.113.7" }],
    }));
    const { user } = await mount(hayabusa);
    await user.click(cellOf(rowOf(0), "Details"));
    await user.keyboard(" ");
    const dialog = await screen.findByRole("dialog");
    expect(await within(dialog).findByText("User: Administrator")).toBeInTheDocument();
    expect(within(dialog).getByText("SrcIP: 203.0.113.7")).toBeInTheDocument();
    const args = callsOf("cell_value")[0].args as { rowId: number; column: string };
    expect(args.column).toBe("Details");
    expect(args.rowId).toBe(5001);
    await user.click(within(dialog).getByRole("button", { name: "Copy" }));
    expect(copy.writeClipboard).toHaveBeenCalledWith("User: Administrator ¦ SrcIP: 203.0.113.7");
    await user.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("the_viewer_traps_focus", async () => {
    const { user } = await mount();
    await user.click(cellOf(rowOf(0), "Message"));
    await user.keyboard(" ");
    const dialog = await screen.findByRole("dialog");
    await waitFor(() => expect(dialog.contains(document.activeElement)).toBe(true));
    for (let i = 0; i < 5; i++) {
      await user.tab();
      expect(dialog.contains(document.activeElement)).toBe(true);
    }
    await user.click(within(dialog).getByRole("button", { name: "Close" }));
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("hostile_cells_render_inert", async () => {
    const { user } = await mount();
    const grid = screen.getByRole("grid");
    expect(grid.querySelector("img")).toBeNull();
    for (const v of [HOSTILE.html, HOSTILE.joiner, HOSTILE.bell, HOSTILE.formula]) {
      expect(within(grid).getByText(displaySafe(v))).toBeInTheDocument();
    }
    expect(within(grid).getByText("report\\u{202E}gpj.exe")).toBeInTheDocument();
    expect(grid.textContent).not.toContain("\u202E");
    expect(grid.textContent).not.toContain("\u0007");
    // The 5,000 character value is drawn clipped, ending with an ellipsis, and as text.
    const clipped = cellOf(rowOf(6), "Message").querySelector("[data-clipped]")!;
    expect(clipped.textContent!.length).toBeLessThan(HOSTILE.long.length);
    expect(clipped.textContent!.endsWith("…")).toBe(true);

    // It opens whole in the viewer; hostile text in the viewer is inert too.
    await user.click(cellOf(rowOf(6), "Message"));
    await user.keyboard(" ");
    let dialog = await screen.findByRole("dialog");
    await waitFor(() => expect(dialog.querySelector(".viewer-text")?.textContent).toBe(HOSTILE.long));
    await user.keyboard("{Escape}");
    for (const [row, column, shown] of [
      [1, "UserName", displaySafe(HOSTILE.html)],
      [2, "UserName", "report\\u{202E}gpj.exe"],
      [3, "ProcessName", displaySafe(HOSTILE.joiner)],
      [4, "Message", displaySafe(HOSTILE.bell)],
      [5, "CommandLine", displaySafe(HOSTILE.formula)],
    ] as const) {
      await user.click(cellOf(rowOf(row), column));
      await user.keyboard(" ");
      dialog = await screen.findByRole("dialog");
      await waitFor(() => expect(dialog.querySelector(".viewer-text")?.textContent).toBe(shown));
      expect(dialog.querySelector("img")).toBeNull();
      expect(dialog.textContent).not.toContain("\u202E");
      expect(dialog.textContent).not.toContain("\u0007");
      await user.keyboard("{Escape}");
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    }
  });

  it("no_old_row_text_is_in_the_dom_after_a_state_change_before_the_new_page_arrives", async () => {
    let n = 0;
    overrideCommand("grid_page", async (args) => {
      n += 1;
      if (n > 1) await new Promise((r) => setTimeout(r, 300));
      return mockCall("grid_page", args);
    });
    await mount();
    const old = cellOf(rowOf(0), "RecordId").textContent!;
    expect(old).toBe("100000");
    fireEvent.click(header("RecordId")); // ascending: still the same first row, so use descending next
    fireEvent.click(header("RecordId"));
    await waitFor(() => expect(lastState().sort).toEqual([{ column: "RecordId", descending: true }]));
    expect(within(screen.getByRole("grid")).queryByText("100000")).toBeNull();
    expect(within(screen.getByRole("grid")).queryByText("100001")).toBeNull();
    await waitFor(() => expect(within(screen.getByRole("grid")).queryByText("104999")).not.toBeNull());
  });

  it("shift_click_across_unloaded_blocks_selects_the_whole_range_and_copy_fetches_it", async () => {
    const { user, status } = await mount();
    await user.click(cellOf(rowOf(10), "Channel"));
    await scrollToRow(1500);
    await waitFor(() => expect(callsOf("grid_page").some((c) => (c.args as { offset: number }).offset === 1400)).toBe(true));
    await waitFor(() => expect(rowOf(1500)).toBeTruthy());
    await waitFor(() => expect(cellOf(rowOf(1500), "Channel").textContent).not.toBe(""), { timeout: 5000 });
    await user.keyboard("{Shift>}");
    await user.click(cellOf(rowOf(1500), "Channel"));
    await user.keyboard("{/Shift}");
    await waitFor(() => expect(statusText(status)).toContain(" · 1,491 selected · "));
    const before = callsOf("grid_page").length;
    await user.keyboard("{Control>}{Shift>}c{/Shift}{/Control}");
    await waitFor(() => expect(copy.writeClipboard).toHaveBeenCalledTimes(1), { timeout: 15_000 });
    const text = vi.mocked(copy.writeClipboard).mock.calls[0][0];
    // The mock holds no newline, so one line per record: the header and 1,491 rows.
    expect(text.split("\n")).toHaveLength(1492);
    const copySlots = callsOf("grid_page").slice(before).map((c) => (c.args as { slot: string }).slot);
    expect(copySlots.length).toBeGreaterThan(0);
    expect(copySlots.every((sl) => sl.startsWith("tab:dataset:mock_events:copy:"))).toBe(true);
  }, 30_000);

  it("selection_click_shift_ctrl_and_the_status_line", async () => {
    const { user, status } = await mount();
    await user.click(cellOf(rowOf(2), "Channel"));
    expect(rowOf(2)).toHaveAttribute("aria-selected", "true");
    await user.keyboard("{Shift>}");
    await user.click(cellOf(rowOf(5), "Channel"));
    await user.keyboard("{/Shift}");
    for (const i of [2, 3, 4, 5]) expect(rowOf(i)).toHaveAttribute("aria-selected", "true");
    await user.keyboard("{Control>}");
    await user.click(cellOf(rowOf(3), "Channel"));
    await user.keyboard("{/Control}");
    expect(rowOf(3)).toHaveAttribute("aria-selected", "false");
    expect(rowOf(4)).toHaveAttribute("aria-selected", "true");
    // The status is a node (its "N hidden" is a button that opens the column manager); the metadata columns but the host's are hidden.
    await waitFor(() => {
      const node = status.mock.calls.at(-1)?.[0] as ReactNode;
      expect(node).not.toBeNull();
      const { container } = render(<>{node}</>);
      expect(container.textContent).toBe("5,000 of 5,000 rows · 3 selected · 37 of 40 columns · 3 hidden ▾ · 0 values failed to convert");
    });
  });

  it("selection_survives_case_changed_by_id", async () => {
    const { user, status, ctx, rerender } = await mount();
    await user.click(cellOf(rowOf(3), "Channel"));
    await user.keyboard("{Shift>}");
    await user.click(cellOf(rowOf(5), "Channel"));
    await user.keyboard("{/Shift}");
    await waitFor(() => expect(statusText(status)).toContain(" · 3 selected · "));
    const before = (await mockCall("grid_page", { ...callsOf("grid_page").at(-1)!.args, queryId: "t", slot: "t" })) as GridPage;
    const [kept, gone, moved] = before.row_ids.slice(3, 6);
    const record = (i: number) => {
      const at = before.columns.findIndex((c) => c.name === "RecordId");
      return before.cells[i][at]!.text;
    };
    // The write takes the middle row out of the answer: the rows after it move up one.
    overrideCommand("grid_page", async (args) => {
      const page = (await mockCall("grid_page", args)) as GridPage;
      const k = page.row_ids.indexOf(gone);
      if (k < 0) return page;
      const drop = <T,>(xs: T[]) => xs.filter((_, i) => i !== k);
      return {
        ...page, row_ids: drop(page.row_ids), marks: drop(page.marks), cells: drop(page.cells), row_rule: drop(page.row_rule),
        search_hits: drop(page.search_hits),
      };
    });
    overrideCommand("grid_row_positions", async (args) => {
      const answer = (await mockCall("grid_row_positions", args)) as Array<[number, number | null]>;
      const at = before.row_ids.indexOf(gone);
      return answer.map(([id, pos]) => [id, id === gone || pos === null ? null : pos > at ? pos - 1 : pos]);
    });
    rerender(
      <ShellCtx.Provider value={{ ...ctx, change: { generation: 1, kinds: ["marks"] } }}>
        <Grid tab={events} active scrollOffset={0} onScroll={() => {}} />
      </ShellCtx.Provider>,
    );
    // The selection is rebuilt from the ids the grid held, through the engine, never from the old offsets.
    await waitFor(() => expect(callsOf("grid_row_positions")).toHaveLength(1));
    const asked = callsOf("grid_row_positions")[0].args as { ids: number[]; slot: string; state: GridState };
    expect(asked.ids).toEqual([kept, gone, moved]);
    expect(asked.slot).toBe("tab:dataset:mock_events:selection");
    expect(asked.state.relation).toBe("mock_events");
    // (Waited for on the rows: `statusText` renders, and a render inside `waitFor` wakes it again.)
    const selectedRows = () => dataRows().filter((r) => r.getAttribute("aria-selected") === "true");
    await waitFor(() => expect(selectedRows().map((r) => r.getAttribute("data-row-index"))).toEqual(["3", "4"]));
    await waitFor(() => expect(cellOf(rowOf(4), "RecordId").textContent).toBe(record(5)));
    expect(statusText(status)).toContain(" · 2 selected · ");
    const selected = selectedRows();
    expect(selected.map((r) => cellOf(r, "RecordId").textContent)).toEqual([record(3), record(5)]);
    // Copy rows takes exactly those two rows.
    screen.getByRole("grid").focus();
    await user.keyboard("{Control>}{Shift>}c{/Shift}{/Control}");
    await waitFor(() => expect(copy.writeClipboard).toHaveBeenCalledTimes(1));
    const lines = vi.mocked(copy.writeClipboard).mock.calls[0][0].split("\n");
    expect(lines).toHaveLength(3);
    // Shift-click extends from the anchor, which moved with its row (index 3 still).
    await user.keyboard("{Shift>}");
    await user.click(cellOf(rowOf(6), "Channel"));
    await user.keyboard("{/Shift}");
    await waitFor(() => expect(statusText(status)).toContain(" · 4 selected · "));
  });

  it("a_late_selection_rebuild_is_not_drawn_and_is_cancelled", async () => {
    const { user, status, ctx, rerender } = await mount();
    await user.click(cellOf(rowOf(2), "Channel"));
    await user.keyboard("{Shift>}");
    await user.click(cellOf(rowOf(4), "Channel"));
    await user.keyboard("{/Shift}");
    await waitFor(() => expect(statusText(status)).toContain(" · 3 selected · "));
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    overrideCommand("grid_row_positions", async (args) => {
      await gate;
      return mockCall("grid_row_positions", args);
    });
    rerender(
      <ShellCtx.Provider value={{ ...ctx, change: { generation: 1, kinds: ["marks"] } }}>
        <Grid tab={events} active scrollOffset={0} onScroll={() => {}} />
      </ShellCtx.Provider>,
    );
    await waitFor(() => expect(callsOf("grid_row_positions")).toHaveLength(1));
    // While the rebuild is out, no row is selected: the old offsets may name other rows now.
    expect(dataRows().filter((r) => r.getAttribute("aria-selected") === "true")).toHaveLength(0);
    // The analyst picks another row before the answer comes: the pick stands and the rebuild is cancelled.
    await waitFor(() => expect(cellOf(rowOf(7), "Channel").textContent).not.toBe(""));
    await user.click(cellOf(rowOf(7), "Channel"));
    const id = (callsOf("grid_row_positions")[0].args as { queryId: string }).queryId;
    await waitFor(() => expect(callsOf("query_cancel").flatMap((c) => (c.args as { queryIds: string[] }).queryIds)).toContain(id));
    await act(async () => {
      release();
      await new Promise((r) => setTimeout(r, 50));
    });
    expect(dataRows().filter((r) => r.getAttribute("aria-selected") === "true").map((r) => r.getAttribute("data-row-index"))).toEqual(["7"]);
    expect(statusText(status)).toContain(" · 1 selected · ");
  });

  /** Click row 10, scroll down and shift-click row `to`: a range over blocks never read. */
  async function selectAcrossUnreadBlocks(user: ReturnType<typeof userEvent.setup>, to: number) {
    await user.click(cellOf(rowOf(10), "Channel"));
    await scrollToRow(to);
    await waitFor(() => expect(rowOf(to)).toBeTruthy());
    await waitFor(() => expect(cellOf(rowOf(to), "Channel").textContent).not.toBe(""), { timeout: 5000 });
    await user.keyboard("{Shift>}");
    await user.click(cellOf(rowOf(to), "Channel"));
    await user.keyboard("{/Shift}");
  }
  const selectedIndexes = () => dataRows().filter((r) => r.getAttribute("aria-selected") === "true").map((r) => r.getAttribute("data-row-index"));
  const reread = (rerender: (ui: ReactNode) => void, ctx: ShellContext, generation = 1) =>
    rerender(
      <ShellCtx.Provider value={{ ...ctx, change: { generation, kinds: ["sources"] } }}>
        <Grid tab={events} active scrollOffset={0} onScroll={() => {}} />
      </ShellCtx.Provider>,
    );

  it("a_selection_over_unread_blocks_survives_case_changed_by_id", async () => {
    const { user, status, ctx, rerender } = await mount();
    await selectAcrossUnreadBlocks(user, 1500);
    // The rows in blocks never read are named by the engine as soon as the selection is made, under the old order.
    await waitFor(() => expect(callsOf("grid_row_ids")).toHaveLength(1));
    const asked = callsOf("grid_row_ids")[0].args as { ranges: Array<[number, number]>; slot: string };
    expect(asked.ranges).toEqual([[10, 1500]]);
    expect(asked.slot).toBe("tab:dataset:mock_events:selection");
    const ids = (await mockCall("grid_row_ids", { ...callsOf("grid_row_ids")[0].args, queryId: "t", slot: "t" })) as number[];
    expect(ids).toHaveLength(1491);
    await act(() => new Promise((r) => setTimeout(r, 50)));
    reread(rerender, ctx);
    await waitFor(() => expect(callsOf("grid_row_positions")).toHaveLength(1));
    expect((callsOf("grid_row_positions")[0].args as { ids: number[] }).ids).toEqual(ids);
    await waitFor(() => expect(selectedIndexes()).toContain("1500"));
    expect(statusText(status)).toContain(" · 1,491 selected · ");
  }, 30_000);

  it("an_evicted_anchor_keeps_its_row_across_case_changed", async () => {
    const { user, status, ctx, rerender } = await mount();
    // The anchor is row 3005 (block 15). Walking back up to the top reads 15 other blocks, so block 15 is dropped.
    const offsets = () => callsOf("grid_page").map((c) => (c.args as { offset: number }).offset);
    for (let b = 1; b <= 15; b++) {
      await scrollToRow(b * 200 + 5);
      await waitFor(() => expect(offsets()).toContain(b * 200));
    }
    await waitFor(() => expect(cellOf(rowOf(3005), "Channel").textContent).not.toBe(""), { timeout: 5000 });
    await user.click(cellOf(rowOf(3005), "Channel"));
    const read = offsets().length;

    for (let b = 14; b >= 0; b--) {

      await scrollToRow(b * 200 + 5);
      await waitFor(() => expect(cellOf(rowOf(b * 200 + 5), "Channel").textContent).not.toBe(""), { timeout: 5000 });
    }
    // Blocks 3 to 0 were read again, so the cap dropped the least recently drawn: block 15, the anchor's.

    expect(offsets().slice(read)).toEqual([600, 400, 200, 0]);
    await waitFor(() => expect(cellOf(rowOf(5), "Channel").textContent).not.toBe(""), { timeout: 5000 });
    await user.keyboard("{Shift>}");
    await user.click(cellOf(rowOf(5), "Channel"));
    await user.keyboard("{/Shift}");
    await untilStatus(status, " · 3,001 selected · ");
    // The range over unread blocks is named by the engine (its anchor's row, 3005, is not in memory any more).
    await waitFor(() => expect(callsOf("grid_row_ids")).toHaveLength(1));
    await act(() => new Promise((r) => setTimeout(r, 50)));
    reread(rerender, ctx);
    await waitFor(() => expect(callsOf("grid_row_positions")).toHaveLength(1));
    await untilStatus(status, " · 3,001 selected · ");
    // Shift-click extends from row 3005, the anchor's own row, not from the first selected row (5).
    await waitFor(() => expect(cellOf(rowOf(7), "Channel").textContent).not.toBe(""), { timeout: 5000 });
    await user.keyboard("{Shift>}");
    await user.click(cellOf(rowOf(7), "Channel"));
    await user.keyboard("{/Shift}");
    await untilStatus(status, " · 2,999 selected · ");
  }, 60_000);

  it("an_anchor_whose_row_left_is_cleared_not_replaced", async () => {
    const { user, status, ctx, rerender } = await mount();
    await user.click(cellOf(rowOf(5), "Channel"));
    await user.keyboard("{Shift>}");
    await user.click(cellOf(rowOf(3), "Channel"));
    await user.keyboard("{/Shift}");
    await waitFor(() => expect(statusText(status)).toContain(" · 3 selected · "));
    const before = (await mockCall("grid_page", { ...callsOf("grid_page").at(-1)!.args, queryId: "t", slot: "t" })) as GridPage;
    const anchorRow = before.row_ids[5];
    // The write takes the anchor's row out of the answer; the other two stay where they are.
    overrideCommand("grid_row_positions", async (args) => {
      const answer = (await mockCall("grid_row_positions", args)) as Array<[number, number | null]>;
      return answer.map(([id, pos]) => [id, id === anchorRow ? null : pos]);
    });
    reread(rerender, ctx);
    await waitFor(() => expect(callsOf("grid_row_positions")).toHaveLength(1));
    await waitFor(() => expect(selectedIndexes()).toEqual(["3", "4"]));
    // No anchor: a shift-click selects the clicked row alone, not a range from row 3.
    await user.keyboard("{Shift>}");
    await user.click(cellOf(rowOf(8), "Channel"));
    await user.keyboard("{/Shift}");
    await waitFor(() => expect(selectedIndexes()).toEqual(["8"]));
    expect(statusText(status)).toContain(" · 1 selected · ");
  });

  it("a_late_row_ids_answer_is_not_stored", async () => {
    const { user, ctx, rerender } = await mount();
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    overrideCommand("grid_row_ids", async (args) => {
      await gate;
      return mockCall("grid_row_ids", args);
    });
    await selectAcrossUnreadBlocks(user, 1500);
    await waitFor(() => expect(callsOf("grid_row_ids")).toHaveLength(1));
    const id = (callsOf("grid_row_ids")[0].args as { queryId: string }).queryId;
    // A plain click on row 1500 replaces the range before the engine answers: the resolve is cancelled.
    await user.click(cellOf(rowOf(1500), "Channel"));
    await waitFor(() => expect(callsOf("query_cancel").flatMap((c) => (c.args as { queryIds: string[] }).queryIds)).toContain(id));
    await act(async () => {
      release();
      await new Promise((r) => setTimeout(r, 50));
    });
    reread(rerender, ctx);
    await waitFor(() => expect(callsOf("grid_row_positions")).toHaveLength(1));
    expect((callsOf("grid_row_positions")[0].args as { ids: number[] }).ids).toHaveLength(1);
    await waitFor(() => expect(selectedIndexes()).toEqual(["1500"]));
  }, 30_000);

  it("a_selection_over_the_action_cap_is_dropped_by_a_reread", async () => {
    // The relation is made 12,000 rows long: the mock's 5,000 again and again, under ids of their own.
    const LONG = 12_000;
    overrideCommand("grid_counts", async (args) => ({ ...((await mockCall("grid_counts", args)) as object), rows: LONG, total: LONG }));
    overrideCommand("grid_page", async (args) => {
      const a = args as { offset: number };
      const lap = Math.floor(a.offset / 5000);
      const page = (await mockCall("grid_page", { ...a, offset: a.offset % 5000 })) as GridPage;
      return { ...page, row_ids: page.row_ids.map((id) => id + lap * 100_000) };
    });
    const { user, status, ctx, rerender } = await mount();
    await selectAcrossUnreadBlocks(user, 10_500);
    await waitFor(() => expect(selectedIndexes()).toContain("10500"));
    expect(statusText(status)).toContain(" · 10,491 selected · ");
    await act(() => new Promise((r) => setTimeout(r, 50)));
    // Past 10,000 rows nothing is resolved, so nothing can be kept: the re-read drops the selection and Copy takes nothing.
    expect(callsOf("grid_row_ids")).toHaveLength(0);
    reread(rerender, ctx);
    await waitFor(() => expect(selectedIndexes()).toEqual([]));
    expect(callsOf("grid_row_positions")).toHaveLength(0);
    expect(statusText(status)).toContain(" · 0 selected · ");
    screen.getByRole("grid").focus();
    await user.keyboard("{Control>}{Shift>}c{/Shift}{/Control}");
    await act(() => new Promise((r) => setTimeout(r, 100)));
    expect(copy.writeClipboard).not.toHaveBeenCalled();
  }, 30_000);

  it("a_layout_change_restarts_a_pending_rebuild_and_drops_its_failure", async () => {
    const { user, ctx, rerender } = await mount();
    await user.click(cellOf(rowOf(2), "Channel"));
    await user.keyboard("{Shift>}");
    await user.click(cellOf(rowOf(4), "Channel"));
    await user.keyboard("{/Shift}");
    let fail!: () => void;
    const gate = new Promise<void>((r) => (fail = r));
    let first = true;
    overrideCommand("grid_row_positions", async (args) => {
      if (!first) return mockCall("grid_row_positions", args);
      first = false;
      await gate;
      throw { code: "invalid", message: "an answer for the old layout" };
    });
    reread(rerender, ctx);
    await waitFor(() => expect(callsOf("grid_row_positions")).toHaveLength(1));
    const oldId = (callsOf("grid_row_positions")[0].args as { queryId: string }).queryId;
    // Hiding a column changes what the grid reads while the rebuild is out: it is cancelled and asked again.
    fireEvent.contextMenu(header("Channel"));
    fireEvent.click(within(await screen.findByRole("menu")).getByRole("menuitem", { name: "Hide" }));
    await waitFor(() => expect(callsOf("query_cancel").flatMap((c) => (c.args as { queryIds: string[] }).queryIds)).toContain(oldId));
    await waitFor(() => expect(callsOf("grid_row_positions")).toHaveLength(2));
    expect((callsOf("grid_row_positions")[1].args as { state: GridState }).state.columns).not.toContain("Channel");
    await act(async () => {
      fail();
      await new Promise((r) => setTimeout(r, 50));
    });
    expect(ctx.reportError).not.toHaveBeenCalled();
    await waitFor(() => expect(selectedIndexes()).toEqual(["2", "3", "4"]));
  });

  it("a_batched_case_change_rereads_the_grid_once", async () => {
    // One write can change several kinds at once (M marks rows and links records): one `case-changed` naming both is one
    // re-read of the rows, not one per kind.
    const { ctx, rerender } = await mount();
    const before = callsOf("grid_page").length;
    const counted = callsOf("grid_counts").length;
    rerender(
      <ShellCtx.Provider value={{ ...ctx, change: { generation: 1, kinds: ["marks", "records"] } }}>
        <Grid tab={events} active scrollOffset={0} onScroll={() => {}} />
      </ShellCtx.Provider>,
    );
    // Waited for on what the re-read draws: the rows again, and the counts read beside them.
    await waitFor(() => expect(callsOf("grid_counts").length).toBeGreaterThan(counted));
    await waitFor(() => expect(dataRows().length).toBeGreaterThan(0));
    await waitFor(() => expect(cellOf(rowOf(0), "Channel").textContent).not.toBe(""));
    expect(callsOf("grid_page").length - before).toBe(1);
  });

  it("a_views_only_case_change_keeps_the_selection", async () => {
    const { user, status, ctx, rerender } = await mount();
    await user.click(cellOf(rowOf(2), "Channel"));
    await waitFor(() => expect(statusText(status)).toContain(" · 1 selected · "));
    rerender(
      <ShellCtx.Provider value={{ ...ctx, change: { generation: 1, kinds: ["views"] } }}>
        <Grid tab={events} active scrollOffset={0} onScroll={() => {}} />
      </ShellCtx.Provider>,
    );
    await act(() => new Promise((r) => setTimeout(r, 50)));
    expect(rowOf(2)).toHaveAttribute("aria-selected", "true");
    expect(statusText(status)).toContain(" · 1 selected · ");
  });

  it("a_notebook_only_case_change_keeps_the_selection", async () => {
    // A saved query added, edited or exported moves no row: the rows and the selection stay, as for a views change.
    const { user, status, ctx, rerender } = await mount();
    await user.click(cellOf(rowOf(2), "Channel"));
    await waitFor(() => expect(statusText(status)).toContain(" · 1 selected · "));
    rerender(
      <ShellCtx.Provider value={{ ...ctx, change: { generation: 1, kinds: ["notebook"] } }}>
        <Grid tab={events} active scrollOffset={0} onScroll={() => {}} />
      </ShellCtx.Provider>,
    );
    await act(() => new Promise((r) => setTimeout(r, 50)));
    expect(rowOf(2)).toHaveAttribute("aria-selected", "true");
    expect(statusText(status)).toContain(" · 1 selected · ");
    expect(callsOf("grid_row_positions")).toHaveLength(0);
  });

  it("arrows_move_the_cell_focus_and_the_cell_menu_copies", async () => {
    const { user } = await mount();
    await user.click(cellOf(rowOf(0), "Channel"));
    await user.keyboard("{ArrowDown}{ArrowRight}");
    expect(cellOf(rowOf(1), "Provider")).toHaveAttribute("data-focused", "true");
    fireEvent.contextMenu(cellOf(rowOf(1), "Provider"));
    const menu = await screen.findByRole("menu");
    expect(within(menu).getAllByRole("menuitem").map((m) => m.textContent)).toEqual([
      "Copy cell", "Copy rows (with headers)", "Show full value (Space)", "Filter in", "Filter out",
      "Mark Malicious (X)", "Mark Suspicious (S)", "Clear mark (U)",
    ]);
    await user.click(within(menu).getByRole("menuitem", { name: "Copy cell" }));
    await waitFor(() => expect(copy.writeClipboard).toHaveBeenCalled());
    expect(screen.queryByRole("menu")).toBeNull();
  });

  it("restores_and_reports_the_scroll_offset", async () => {
    const { onScroll } = await mount(events, 22 * 300);
    await waitFor(() => expect(callsOf("grid_page").some((c) => (c.args as { offset: number }).offset === 200)).toBe(true));
    await scrollToRow(10);
    expect(onScroll).toHaveBeenLastCalledWith(220);
  });
});

describe("a relation of traces", () => {
  const trace = (tab: Partial<Tab> = {}): Tab => ({ id: "dataset:trace_sessions", kind: "dataset", relation: "trace_sessions", ...tab });
  const listed = () => openFromList(initialTabs(), "trace_sessions", "dataset").tabs.at(-1)!;
  const bar = () => screen.getByRole("region", { name: "Filters" });
  const chipLabels = () => within(bar()).queryAllByRole("listitem").map((c) => c.textContent);
  beforeEach(() => setMockRecorded([...FIXTURES.overview_relations(), traceRelation()]));

  it("opened_from_the_dataset_list_hides_routine_rows_with_a_chip_that_can_go", async () => {
    const { user } = await mount(listed());
    expect(lastState().chips).toEqual([
      {
        id: "routine-hidden", label: "Routine hidden", enabled: true, origin: "preset",
        filter: { column: "routine", op: "is_empty", value: null, case_sensitive: false },
      },
    ]);
    expect(within(bar()).getByText("Routine hidden")).toBeInTheDocument();
    await waitFor(() => expect(dataRows()).toHaveLength(2));
    // Off, and on again.
    const box = within(bar()).getByRole("switch", { name: "Use filter Routine hidden" });
    expect(box).toBeChecked();
    await user.click(box);
    await waitFor(() => expect(dataRows()).toHaveLength(3));
    expect(within(bar()).getByText("Routine hidden")).toBeInTheDocument();
    await user.click(box);
    await waitFor(() => expect(dataRows()).toHaveLength(2));
    // Removed, it stays away.
    await user.click(within(bar()).getByRole("button", { name: /^Remove filter/ }));
    await waitFor(() => expect(dataRows()).toHaveLength(3));
    expect(chipLabels()).toEqual([]);
  });

  it("open_unfiltered_has_no_routine_chip", async () => {
    const { ctx, rerender } = await mount(listed());
    const openScoped = vi.fn();
    // The third row, which is routine: this tab's chip hides it.
    const hidden = { tabId: "dataset:trace_sessions", rowId: (await rowIds("trace_sessions"))[2] };
    rerender(
      <ShellCtx.Provider value={{ ...ctx, openScoped, pendingRow: hidden, clearPendingRow: () => {} }}>
        <Grid tab={listed()} active scrollOffset={0} onScroll={() => {}} />
      </ShellCtx.Provider>,
    );
    fireEvent.click(await screen.findByRole("button", { name: /unfiltered/i }));
    expect((openScoped.mock.calls[0][0] as Tab).seed!.state.chips).toEqual([]);
  });

  it("a_time_only_link_shows_a_clock_and_words_and_exact_is_text", async () => {
    const { user } = await mount(trace());
    await waitFor(() => expect(dataRows()).toHaveLength(3));
    const link = (row: number) => cellOf(rowOf(row), "link");
    expect(link(0)).toHaveTextContent(/^exact$/);
    expect(link(0).querySelector(".time-only")).toBeNull();
    const mark = link(1).querySelector(".time-only")!;
    expect(mark).toHaveTextContent("◷ time only");
    expect(mark.querySelector("[aria-hidden='true']")).toHaveTextContent("◷");
    // The same text in another column is left as it is.
    expect(cellOf(rowOf(1), "summary")).toHaveTextContent(/^time_only$/);
    // Copy and the filter take the stored value.
    fireEvent.contextMenu(link(1));
    await user.click(await screen.findByRole("menuitem", { name: "Copy cell" }));
    await waitFor(() => expect(copy.writeClipboard).toHaveBeenLastCalledWith("time_only"));
    fireEvent.contextMenu(link(1));
    await user.click(await screen.findByRole("menuitem", { name: "Filter in" }));
    await waitFor(() => expect(lastState().chips[0]?.filter).toMatchObject({ column: "link", op: "eq", value: "time_only" }));
  });

  it("the_summary_is_wide_enough_to_tell_rows_apart_unless_a_layout_says_otherwise", async () => {
    const width = () => {
      const head = screen.getAllByRole("columnheader").find((h) => h.querySelector(".col-name")?.textContent === "summary")!;
      return parseInt(head.style.width, 10);
    };
    const first = await mount(trace());
    expect(width()).toBe(480);
    first.unmount();
    const { settings } = await settingsGet();
    const layout = { order: [], widths: { summary: 90 }, hidden: [], pinned: [] };
    await settingsUpdate({ ...settings, layouts: { ...settings.layouts, trace_sessions: layout } });
    const second = await mount(trace());
    expect(width()).toBe(90);
    second.unmount();
    // Another dataset's `summary` is a text like any other.
    setMockRecorded([...FIXTURES.overview_relations(), traceRelation("web_links")]);
    await mount({ id: "dataset:web_links", kind: "dataset", relation: "web_links" });
    expect(width()).toBe(160);
  });

  it("a_link_column_of_any_other_dataset_is_shown_as_written", async () => {
    setMockRecorded([...FIXTURES.overview_relations(), traceRelation("web_links")]);
    await mount({ id: "dataset:web_links", kind: "dataset", relation: "web_links" });
    await waitFor(() => expect(dataRows()).toHaveLength(3));
    expect(cellOf(rowOf(1), "link")).toHaveTextContent(/^time_only$/);
  });
});
