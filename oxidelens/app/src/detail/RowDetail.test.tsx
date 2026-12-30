import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactNode } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { caseOpen, caseSummary, settingsGet } from "../api";
import type { CaseSummary } from "../contract/generated/CaseSummary";
import type { Chip } from "../contract/generated/Chip";
import type { RowView } from "../contract/generated/RowView";
import type { SourceRecord } from "../contract/generated/SourceRecord";
import type { WindowTotal } from "../contract/generated/WindowTotal";
import { MergedTab } from "../grid/MergedTab";
import { HOSTILE } from "../mock/generated";
import { mockCall } from "../mock/backend";
import { ShellCtx, type ShellContext } from "../shell/context";
import type { Tab } from "../shell/tabs";
import { callsOf, overrideCommand } from "../test/backend";
import Grid from "../grid/Grid";
import * as copy from "../grid/copy";
import RowDetail from "./RowDetail";

vi.mock("../grid/copy", async (orig) => ({ ...(await orig<typeof import("../grid/copy")>()), writeClipboard: vi.fn(async () => {}) }));

const NY = "2026-01-04 21:13:58.2040000 -05:00";
/** What the mock holds for row 1: the stored (UTC) text of a column. */
async function stored(column: string): Promise<string | null> {
  const v = await mockCall<RowView>("row_view", { queryId: "t", slot: "t", rowId: 1, zone: "UTC" });
  return v.fields.find((f) => f.meta.name === column)!.text;
}

type Args = Record<string, unknown> | undefined;

/** The mock's answer for `rowId` with `edit` applied, as a `row_view` override. */
function viewOverride(edit: (v: RowView) => void) {
  overrideCommand("row_view", async (args: Args) => {
    const v = await mockCall<RowView>("row_view", args);
    edit(v);
    return v;
  });
}
const setField = (v: RowView, column: string, text: string | null) => {
  const f = v.fields.find((x) => x.meta.name === column)!;
  f.text = text;
  v.detail.fields.find(([n]) => n === column)![1].text = text;
};

/** What the pane hands to the status bar. One function, as the shell's is the same from render to render. */
const reported = vi.fn();

interface Mounted {
  ctx: ShellContext;
  openScoped: ReturnType<typeof vi.fn>;
  openRow: ReturnType<typeof vi.fn>;
  onFilter: ReturnType<typeof vi.fn>;
  onShowRow: ReturnType<typeof vi.fn>;
  container: HTMLElement;
  unmount(): void;
  rerender(summary: CaseSummary, rowId?: number, generation?: number): void;
  user: ReturnType<typeof userEvent.setup>;
}

async function mount(opts: { rowId?: number; zone?: string } = {}): Promise<Mounted> {
  await caseOpen("/cases/x.duckdb");
  const base = await caseSummary("t");
  const summary: CaseSummary = { ...base, display_zone: opts.zone ?? base.display_zone };
  const settings = (await settingsGet()).settings;
  const openScoped = vi.fn();
  const openRow = vi.fn();
  const onFilter = vi.fn();
  const onShowRow = vi.fn();
  const ctxOf = (s: CaseSummary, generation = 0): ShellContext => ({
    summary: s, settings, change: { generation, kinds: [] }, openDataset: () => {}, openScoped, openRow, setGridStatus: () => {},
    setRightPane: () => {}, rightPane: null, scroll: { get: () => 0, set: () => {} }, reportError: reported, saveLayout: vi.fn(), setHistogram: vi.fn(),
    saveColourRules: vi.fn(),
  });
  const tree = (s: CaseSummary, rowId: number, generation = 0) => (
    <ShellCtx.Provider value={ctxOf(s, generation)}>
      <RowDetail rowId={rowId} onFilter={onFilter} onShowRow={onShowRow} />
    </ShellCtx.Provider>
  );
  const utils = render(tree(summary, opts.rowId ?? 1));
  return {
    container: utils.container, unmount: utils.unmount, ctx: ctxOf(summary), openScoped, openRow, onFilter, onShowRow, user: userEvent.setup(),
    rerender: (s, rowId = opts.rowId ?? 1, generation = 0) => utils.rerender(tree(s, rowId, generation)),
  };
}

const field = (name: string) => screen.getByTestId(`field-${name}`);
const settle = (ms = 100) => act(() => new Promise((r) => setTimeout(r, ms)));

beforeEach(() => {
  vi.mocked(copy.writeClipboard).mockClear();
  reported.mockClear();
});

describe("row detail", () => {
  it("detail_shows_full_precision_in_zone", async () => {
    viewOverride((v) => {
      v.zone = "America/New_York";
      v.fields.find((f) => f.meta.name === "TimeCreated")!.display = NY;
    });
    const m = await mount({ zone: "America/New_York" });
    await waitFor(() => expect(field("TimeCreated")).toHaveTextContent(NY));
    // The stored UTC text is not what is drawn as the value, and no digit of the fraction is lost.
    expect(field("TimeCreated")).not.toHaveTextContent((await stored("TimeCreated"))!);
    expect(callsOf("row_view").at(-1)!.args).toMatchObject({ rowId: 1, zone: "America/New_York", slot: "detail" });
    // The zone changes: the row is read again in the new zone, and no old answer is drawn meanwhile.
    viewOverride((v) => {
      v.zone = "UTC";
      v.fields.find((f) => f.meta.name === "TimeCreated")!.display = "2026-01-05 02:14:03.0036349 Z";
    });
    m.rerender({ ...(await caseSummary("t")), display_zone: "UTC" });
    await waitFor(() => expect(field("TimeCreated")).toHaveTextContent("2026-01-05 02:14:03.0036349 Z"));
    expect(callsOf("row_view").at(-1)!.args).toMatchObject({ zone: "UTC" });
  });

  it("hide_empty_hides_empty_fields", async () => {
    viewOverride((v) => {
      setField(v, "_triage_identity", null);
      setField(v, "UserName", "");
    });
    const { user } = await mount();
    await waitFor(() => expect(field("EventId")).toBeInTheDocument());
    expect(field("_triage_identity")).toBeInTheDocument();
    expect(field("UserName")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Hide empty" }));
    expect(screen.queryByTestId("field-_triage_identity")).toBeNull();
    expect(screen.queryByTestId("field-UserName")).toBeNull();
    expect(field("EventId")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Show all" }));
    expect(field("_triage_identity")).toBeInTheDocument();
  });

  it("pivot_counts_and_open_merged_tab", async () => {
    overrideCommand("around_totals", (a: Args) => (a!.windows as number[]).map((seconds, i): WindowTotal => ({ seconds, rows: [7, 31, 412][i] })));
    const m = await mount();
    await waitFor(() => expect(screen.getByRole("button", { name: "±1 min · 7" })).toBeInTheDocument());
    expect(callsOf("around_totals").at(-1)!.args).toMatchObject({ rowId: 1, windows: [60, 300, 3600], slot: "detail:around" });
    expect(screen.getByRole("button", { name: "±5 min · 31" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "±1 h · 412" })).toBeInTheDocument();
    await m.user.click(screen.getByRole("button", { name: "±5 min · 31" }));
    expect(m.openScoped).toHaveBeenCalledTimes(1);
    const tab = m.openScoped.mock.calls[0][0] as Tab;
    expect(tab.kind).toBe("merged");
    const anchor = (await mockCall<RowView>("row_view", { queryId: "t", slot: "t", rowId: 1, zone: "UTC" })).anchor!;
    expect(tab.merged!.source).toEqual({ around: { host: anchor.host, at: anchor.at, window_seconds: 300 } });

    // The merged tab lists the rows around, with the written value of an untimed-in-zone row labelled ?tz.
    const open = vi.fn();
    const tabCtx: ShellContext = { ...m.ctx, openRow: open };
    render(
      <ShellCtx.Provider value={tabCtx}>
        <MergedTab tab={tab} active />
      </ShellCtx.Provider>,
    );
    await waitFor(() => expect(screen.getAllByRole("row").length).toBeGreaterThan(2));
    expect(screen.getAllByRole("columnheader").map((h) => h.textContent)).toEqual(["", "", "Time", "Host", "Dataset", "Summary", ""]);
    expect(callsOf("merged_page").at(-1)!.args).toMatchObject({ source: tab.merged!.source, zone: "UTC" });
    const first = screen.getAllByRole("row")[1];
    expect(within(first).getByText(/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d/)).toBeInTheDocument();
    await userEvent.click(within(first).getByRole("button", { name: "open" }));
    // The earliest row around, of whichever relation the mock serves it from (its own or the recorded case's).
    expect(open).toHaveBeenCalledWith(expect.any(String), expect.any(Number));
    expect(first.textContent).toContain(open.mock.calls[0][0]);
  });

  it("merged_tab_labels_a_time_it_could_not_convert", async () => {
    overrideCommand("merged_page", () => ({
      items: [
        {
          row: { row_id: 9, relation: "mock_events", time: "2026-01-05 02:13:58", time_semantics: "unknown", host: "WS01", summary: "x", mark: null },
          display_time: null,
        },
      ],
      truncated: false,
    }));
    const m = await mount();
    const tab: Tab = { id: "m", kind: "merged", relation: null, title: "t", merged: { source: { around: { host: "WS01", at: "2026-01-05T02:13:58.2040000Z", window_seconds: 60 } } } };
    render(
      <ShellCtx.Provider value={m.ctx}>
        <MergedTab tab={tab} active />
      </ShellCtx.Provider>,
    );
    await waitFor(() => expect(screen.getAllByRole("row").length).toBeGreaterThan(1));
    const row = screen.getAllByRole("row")[1];
    expect(row).toHaveTextContent("2026-01-05 02:13:58");
    expect(within(row).getByText("?tz")).toBeInTheDocument();
  });

  it("untimed_row_has_no_pivot", async () => {
    overrideCommand("around_totals", () => Promise.reject({ code: "invalid", message: "row 1 has no usable time" }));
    viewOverride((v) => {
      v.anchor = null;
    });
    await mount();
    await waitFor(() => expect(screen.getByText("no time on this row")).toBeInTheDocument());
    expect(callsOf("around_totals").length).toBeGreaterThan(0); // the engine's `invalid` is what says it
    expect(screen.queryByRole("button", { name: /±/ })).toBeNull();
  });

  it("the_engines_anchor_opens_the_merged_tab_unchanged", async () => {
    // The stored text of the time is in another shape than the anchor's; the pivot uses the anchor as the engine gave it.
    viewOverride((v) => {
      setField(v, "TimeCreated", "2026-01-05 02:13:58");
      v.anchor = { host: "SRV01", at: "2026-01-05T02:13:58.204000Z" };
    });
    const m = await mount();
    const button = await screen.findByRole("button", { name: /^±1 h · \d+$/ });
    await waitFor(() => expect(button).toBeEnabled());
    await m.user.click(button);
    const tab = m.openScoped.mock.calls[0][0] as Tab;
    expect(tab.merged!.source).toEqual({ around: { host: "SRV01", at: "2026-01-05T02:13:58.204000Z", window_seconds: 3600 } });
  });

  it("a_row_without_an_anchor_cannot_open_a_pivot", async () => {
    viewOverride((v) => {
      v.anchor = null;
    });
    await mount();
    const button = await screen.findByRole("button", { name: /^±1 min · \d+$/ });
    await waitFor(() => expect(button).toBeDisabled());
  });

  it("the_title_is_the_summary_line_or_the_relation_and_row", async () => {
    viewOverride((v) => {
      v.summary = "Security · 4625 · An account failed to log on";
    });
    const m = await mount();
    expect(await screen.findByTestId("detail-title")).toHaveTextContent("Security · 4625 · An account failed to log on");
    expect(screen.getByTestId("detail-row")).toHaveTextContent("row 1");
    viewOverride((v) => {
      v.summary = null;
    });
    m.rerender(await caseSummary("t"), 2);
    await waitFor(() => expect(screen.getByTestId("detail-row")).toHaveTextContent("row 2"));
    expect(screen.getByTestId("detail-title")).toHaveTextContent("mock_events");
    // A hostile summary is text.
    viewOverride((v) => {
      v.summary = HOSTILE.html + HOSTILE.bidi;
    });
    m.rerender(await caseSummary("t"), 3);
    await waitFor(() => expect(screen.getByTestId("detail-row")).toHaveTextContent("row 3"));
    expect(screen.getByTestId("detail-title")).toHaveTextContent(HOSTILE.html + "report\\u{202E}gpj.exe");
    expect(m.container.querySelector("img")).toBeNull();
  });

  it("provenance_shows_locator_and_manifest_check", async () => {
    viewOverride((v) => {
      v.provenance = {
        host: "WS01", source_id: 3, derived: false, run_id: "20260104000000-aaaa", evidence_path: "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx",
        locator: ["EventRecordId", "88213"], output_file: "Processed-WS01/EventLogs/evtx.csv", output_file_listed: true,
      };
    });
    await mount();
    const box = await screen.findByRole("region", { name: "Provenance" });
    expect(box).toHaveTextContent("WS01");
    expect(box).toHaveTextContent("20260104000000-aaaa");
    expect(box).toHaveTextContent("Security.evtx");
    expect(box).toHaveTextContent("record 88213");
    expect(box).toHaveTextContent("Processed-WS01/EventLogs/evtx.csv");
    expect(box).toHaveTextContent("✓ listed in the run manifest");
    expect(box.textContent).not.toMatch(/hash/i);
  });

  it("provenance_says_not_listed_and_says_nothing_when_unknown", async () => {
    viewOverride((v) => {
      v.provenance.output_file_listed = false;
    });
    const { rerender } = await mount();
    expect(await screen.findByText("not listed")).toBeInTheDocument();
    viewOverride((v) => {
      v.provenance.output_file_listed = null;
    });
    rerender(await caseSummary("t"), 2);
    await waitFor(() => expect(callsOf("row_view").length).toBeGreaterThan(1));
    await waitFor(() => expect(screen.queryByText("not listed")).toBeNull());
    expect(screen.queryByText(/listed in the run manifest/)).toBeNull();
  });

  it("copy_as_json_uses_stored_text", async () => {
    viewOverride((v) => {
      v.fields.find((f) => f.meta.name === "TimeCreated")!.display = NY;
      setField(v, "UserName", null);
    });
    const { user } = await mount();
    await waitFor(() => expect(field("TimeCreated")).toBeInTheDocument());
    await user.click(screen.getByRole("button", { name: "Copy as JSON" }));
    await waitFor(() => expect(copy.writeClipboard).toHaveBeenCalledTimes(1));
    const json = vi.mocked(copy.writeClipboard).mock.calls[0][0];
    const obj = JSON.parse(json) as Record<string, string | null>;
    const time = (await stored("TimeCreated"))!;
    expect(obj.TimeCreated).toBe(time);
    expect(json).not.toContain("-05:00");
    expect(obj.UserName).toBeNull();
    expect(obj.EventId).toBe(await stored("EventId"));
    // A single value copies as its stored text as well.
    await user.click(screen.getByRole("button", { name: "Copy TimeCreated" }));
    expect(copy.writeClipboard).toHaveBeenLastCalledWith(time);
  });

  it("filter_in_and_out_make_cell_chips", async () => {
    viewOverride((v) => {
      setField(v, "UserName", null);
      setField(v, "Computer", "");
    });
    const { user, onFilter } = await mount();
    await waitFor(() => expect(field("EventId")).toBeInTheDocument());
    const id = (await stored("EventId"))!;
    await user.click(screen.getByRole("button", { name: "Filter in EventId" }));
    await user.click(screen.getByRole("button", { name: "Filter out EventId" }));
    await user.click(screen.getByRole("button", { name: "Filter in UserName" }));
    await user.click(screen.getByRole("button", { name: "Filter out Computer" }));
    const leaves = (onFilter.mock.calls as [Chip][]).map(([c]) => c.filter);
    expect(leaves).toEqual([
      { column: "EventId", op: "eq", value: id, case_sensitive: true },
      { column: "EventId", op: "ne", value: id, case_sensitive: true },
      { column: "UserName", op: "is_empty", value: null, case_sensitive: false },
      { column: "Computer", op: "ne", value: "", case_sensitive: true },
    ]);
  });

  it("superseded_row_links_its_current_row", async () => {
    viewOverride((v) => {
      v.detail.standing = "superseded";
      v.detail.current_row = 77;
      v.detail.active = false;
    });
    const { user, onShowRow } = await mount();
    expect(await screen.findByText(/superseded/i)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Show the current row (77)" }));
    expect(onShowRow).toHaveBeenCalledWith(77);
  });

  it("removed_row_says_so", async () => {
    viewOverride((v) => {
      v.detail.standing = "removed";
      v.detail.fields = [];
      v.fields = [];
    });
    await mount();
    expect(await screen.findByText(/removed/i)).toBeInTheDocument();
  });

  it("tags_notes_and_the_mark_are_shown", async () => {
    viewOverride((v) => {
      v.detail.tags = ["lateral-movement"];
      v.detail.notes = [{ id: 1, row_id: 1, text: "seen on SRV01\nsecond line", written_by: "analyst:analyst01", written_at: "2026-01-06T10:00:00Z" }];
      v.detail.mark = "suspicious";
    });
    await mount();
    expect(await screen.findByText("lateral-movement")).toBeInTheDocument();
    expect(screen.getByText(/seen on SRV01/)).toBeInTheDocument();
    // Step 3 makes them editable (Marks.test.tsx): the mark is drawn with its glyph, and the tag and note boxes start empty.
    expect(within(screen.getByRole("region", { name: "Marks" })).getByRole("img", { name: "suspicious" })).toBeInTheDocument();
    expect(screen.getByRole("textbox", { name: "New tag" })).toHaveValue("");
    expect(screen.getByRole("textbox", { name: "New note" })).toHaveValue("");
  });

  it("hostile_values_in_detail_render_inert", async () => {
    viewOverride((v) => {
      setField(v, "UserName", HOSTILE.html);
      setField(v, "ProcessName", HOSTILE.bidi);
      setField(v, "Message", HOSTILE.long);
      setField(v, "CommandLine", HOSTILE.formula);
      setField(v, "Channel", HOSTILE.bell + " " + HOSTILE.joiner);
      const f = v.fields.find((x) => x.meta.name === "Computer")!;
      f.meta = { ...f.meta, name: HOSTILE.html }; // a copy: the mock shares its column objects
      v.detail.fields.find(([n]) => n === "Computer")![0] = HOSTILE.html;
      v.detail.tags = [HOSTILE.html];
      v.detail.notes = [{ id: 1, row_id: 1, text: HOSTILE.bidi, written_by: HOSTILE.html, written_at: "2026-01-06T10:00:00Z" }];
      v.provenance.evidence_path = HOSTILE.bidi;
      v.provenance.host = HOSTILE.html;
    });
    const { container, user } = await mount();
    await waitFor(() => expect(field("UserName")).toBeInTheDocument());
    expect(container.querySelector("img")).toBeNull();
    expect(field("UserName")).toHaveTextContent(HOSTILE.html);
    expect(field("ProcessName")).toHaveTextContent("report\\u{202E}gpj.exe");
    expect(field("Channel")).toHaveTextContent("ring\\u{0007}ring a\\u{200D}b"); // bell and joiner escaped
    expect(field("CommandLine")).toHaveTextContent(HOSTILE.formula);
    expect(field("Message").textContent).toContain(HOSTILE.long.slice(0, 200)); // shown whole, not clipped
    expect(field("Message").textContent).toContain(HOSTILE.long.slice(-200));
    expect(container.innerHTML).not.toContain("\u202E");
    // Copy as JSON carries the bytes as stored.
    await user.click(screen.getByRole("button", { name: "Copy as JSON" }));
    await waitFor(() => expect(copy.writeClipboard).toHaveBeenCalled());
    const obj = JSON.parse(vi.mocked(copy.writeClipboard).mock.calls[0][0]) as Record<string, string>;
    expect(obj.ProcessName).toBe(HOSTILE.bidi);
    expect(obj.Message).toBe(HOSTILE.long);
    expect(obj.CommandLine).toBe(HOSTILE.formula);
    expect(obj[HOSTILE.html]).toBe(await stored("Computer"));
  });

  it("a_slow_old_row_is_not_drawn_after_another_is_selected", async () => {
    overrideCommand("row_view", async (args: Args) => {
      const v = await mockCall<RowView>("row_view", args);
      if (args!.rowId === 1) await new Promise((r) => setTimeout(r, 150));
      return v;
    });
    const m = await mount({ rowId: 1 });
    m.rerender(await caseSummary("t"), 2);
    await settle(300);
    expect(screen.getByTestId("detail-row")).toHaveTextContent("2");
    expect(screen.getByTestId("detail-row")).not.toHaveTextContent(/\b1\b/);
    // The first read was told to stop.
    expect(callsOf("query_cancel").length).toBeGreaterThan(0);
  });

  it("detail_keeps_its_rows_while_it_re_reads", async () => {
    const m = await mount({ rowId: 1 });
    await screen.findByTestId("detail-row");
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const oldText = field("Computer").textContent;
    overrideCommand("row_view", async (args: Args) => {
      await gate;
      const v = await mockCall<RowView>("row_view", args);
      setField(v, "Computer", "WS99-RE-READ");
      return v;
    });
    m.rerender(await caseSummary("t"), 1, 1); // case-changed: a new generation, the same row
    await settle(50);
    expect(screen.getByTestId("detail-row")).toHaveTextContent("1"); // the old detail stays up
    expect(field("Computer").textContent).toBe(oldText);
    expect(oldText).not.toContain("WS99-RE-READ");
    expect(screen.queryByText(/Loading row/)).toBeNull();
    release();
    await waitFor(() => expect(field("Computer").textContent).toContain("WS99-RE-READ")); // the new answer replaces it
    expect(callsOf("row_view")).toHaveLength(2);
  });

  it("a_different_row_does_not_show_the_old_one_while_it_loads", async () => {
    const m = await mount({ rowId: 1 });
    await screen.findByTestId("detail-row");
    overrideCommand("row_view", () => new Promise(() => {}));
    m.rerender(await caseSummary("t"), 2);
    await settle(50);
    expect(screen.queryByTestId("detail-row")).toBeNull();
    expect(screen.getByText(/Loading row 2/)).toBeInTheDocument();
  });
});

// ---- the grid hands the selected row to the right pane --------------------------------------------------------------
describe("the grid and the right pane", () => {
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
      },
    });
  });

  it("a_single_selection_and_enter_load_the_row", async () => {
    await caseOpen("/cases/x.duckdb");
    const summary = await caseSummary("t");
    const settings = (await settingsGet()).settings;
    let pane: ReactNode = null;
    const ctx: ShellContext = {
      summary, settings, change: { generation: 0, kinds: [] }, openDataset: () => {}, openScoped: () => {}, setGridStatus: () => {},
      setRightPane: (n) => {
        pane = n;
      },
      rightPane: null, scroll: { get: () => 0, set: () => {} }, reportError: vi.fn(), saveLayout: vi.fn(), setHistogram: vi.fn(), saveColourRules: vi.fn(),
    };
    const tab: Tab = { id: "dataset:mock_events", kind: "dataset", relation: "mock_events" };
    render(
      <ShellCtx.Provider value={ctx}>
        <Grid tab={tab} active scrollOffset={0} onScroll={() => {}} />
      </ShellCtx.Provider>,
    );
    await waitFor(() => expect(screen.queryAllByRole("row").filter((r) => r.getAttribute("data-row-index") !== null).length).toBeGreaterThan(0));
    expect(callsOf("row_view")).toHaveLength(0);
    const row = screen.queryAllByRole("row").find((r) => r.getAttribute("data-row-index") === "2")!;
    fireEvent.click(within(row).getAllByRole("gridcell")[1]);
    await waitFor(() => expect(pane).not.toBeNull());
    const shown = render(<ShellCtx.Provider value={ctx}>{pane}</ShellCtx.Provider>);
    await waitFor(() => expect(callsOf("row_view").at(-1)!.args).toMatchObject({ rowId: 3 }));
    shown.unmount();
    // Enter on the focused row shows it too (here the row is already the selection).
    fireEvent.keyDown(screen.getByRole("grid", { name: "Rows" }), { key: "ArrowDown" });
    fireEvent.keyDown(screen.getByRole("grid", { name: "Rows" }), { key: "Enter" });
    await waitFor(() => expect(callsOf("row_view").length).toBeGreaterThan(0));
    const shown2 = render(<ShellCtx.Provider value={ctx}>{pane}</ShellCtx.Provider>);
    await waitFor(() => expect(callsOf("row_view").at(-1)!.args).toMatchObject({ rowId: 4 }));
    shown2.unmount();
  });
});

describe("a row of a trace", () => {
  const link = (relation: string, text: string, derived = true) =>
    viewOverride((v) => {
      v.detail.relation = relation;
      v.provenance.derived = derived;
      v.fields = [{ ...v.fields[0], meta: { ...v.fields[0].meta, name: "link" }, text, display: null, failed: false }];
    });

  it("a_time_only_link_shows_a_clock_and_words_and_keeps_its_stored_value", async () => {
    link("trace_actions", "time_only");
    const { user, onFilter } = await mount();
    const f = await screen.findByTestId("field-link");
    expect(f.querySelector(".time-only")).toHaveTextContent("◷ time only");
    await user.click(within(f).getByRole("button", { name: "Copy link" }));
    expect(copy.writeClipboard).toHaveBeenLastCalledWith("time_only");
    await user.click(within(f).getByRole("button", { name: "Filter in link" }));
    expect((onFilter.mock.calls[0][0] as Chip).filter).toMatchObject({ column: "link", value: "time_only" });
  });

  it("says_it_is_from_a_trace_where_it_is_named_and_has_no_raw_record", async () => {
    link("trace_actions", "exact");
    const first = await mount();
    const title = (await screen.findByTestId("detail-title")).parentElement!;
    expect(within(title).getByText("from a trace")).toBeInTheDocument();
    expect(screen.getByRole("region", { name: "Row as the trace wrote it" })).toBeInTheDocument();
    expect(screen.getByRole("heading", { name: "Row as the trace wrote it" })).toBeInTheDocument();
    expect(first.container.textContent).not.toMatch(/raw record/i);
    first.unmount();
    // Any other row is as it was, also one of a loose file with a trace's name.
    link("trace_actions", "exact", false);
    await mount();
    await screen.findByTestId("detail-title");
    expect(screen.queryByText("from a trace")).toBeNull();
    expect(screen.getByRole("heading", { name: "Raw record" })).toBeInTheDocument();
  });

  it("a_row_linked_by_time_alone_says_so_beside_its_name", async () => {
    link("trace_actions", "time_only");
    const first = await mount();
    const head = () => screen.getByTestId("detail-title").closest("header")!;
    await screen.findByTestId("detail-title");
    expect(within(head()).getByText("from a trace")).toBeInTheDocument();
    expect(head().querySelector(".time-only")).toHaveTextContent("◷ time only");
    first.unmount();
    // Not an exact one, nor a row of another dataset with such a column.
    link("trace_actions", "exact");
    const second = await mount();
    await screen.findByTestId("detail-title");
    expect(head().querySelector(".time-only")).toBeNull();
    second.unmount();
    link("web_links", "time_only", false);
    await mount();
    await screen.findByTestId("detail-title");
    expect(head().querySelector(".time-only")).toBeNull();
  });

  it("the_title_has_a_line_of_its_own", async () => {
    link("trace_actions", "time_only");
    await mount();
    const title = await screen.findByTestId("detail-title");
    const [first, second] = [...title.closest("header")!.children];
    expect(first).toBe(title);
    expect(second).toHaveClass("detail-meta");
    expect(within(second as HTMLElement).getByTestId("detail-row")).toBeInTheDocument();
    expect(within(second as HTMLElement).getByText("from a trace")).toBeInTheDocument();
    expect(within(second as HTMLElement).getByRole("button", { name: "Hide empty" })).toBeInTheDocument();
  });

  it("an_exact_link_and_another_dataset_s_link_are_text", async () => {
    link("trace_actions", "exact");
    const first = await mount();
    expect((await screen.findByTestId("field-link")).querySelector(".field-value")).toHaveTextContent(/^exact$/);
    first.unmount();
    link("web_links", "time_only", false);
    await mount();
    expect((await screen.findByTestId("field-link")).querySelector(".field-value")).toHaveTextContent(/^time_only$/);
  });
});

describe("the records a row of a trace was read from", () => {
  const source = (found: SourceRecord["found"], over: Partial<SourceRecord> = {}): SourceRecord => ({
    host: "WS01", file: "Security.evtx", channel: "Security", event_id: 4624, record_id: 11, time: "2026-01-05T02:40:00.0000000Z", found, ...over,
  });
  const answer = (items: SourceRecord[], truncated = false) => overrideCommand("source_records", () => ({ items, truncated }));
  const derived = (value = true, standing?: RowView["detail"]["standing"]) =>
    viewOverride((v) => {
      v.provenance.derived = value;
      if (standing) v.detail.standing = standing;
    });
  const section = () => screen.findByRole("region", { name: "Source records" });
  const items = async () => (await within(await section()).findAllByRole("listitem")).map((li) => li.textContent);

  it("each_record_found_opens_its_event_row", async () => {
    derived();
    answer([
      source({ kind: "row", row_id: 41, time_checked: true }),
      source({ kind: "several", row_ids: [51, 52], total: 2, time_checked: true }, { record_id: 12 }),
    ]);
    const m = await mount();
    await m.user.click(await within(await section()).findByRole("button", { name: "WS01 · Security 4624 · record 11 · 2026-01-05T02:40:00.0000000Z" }));
    expect(m.openRow).toHaveBeenLastCalledWith("evtxtriage_events", 41);
    const [one, two] = await items();
    expect(one).not.toContain("time not checked");
    expect(two).toMatch(/record 12 .* 2 events match: row 51, row 52$/);
    await m.user.click(screen.getByRole("button", { name: "row 52" }));
    expect(m.openRow).toHaveBeenLastCalledWith("evtxtriage_events", 52);
    expect(callsOf("source_records")[0].args).toMatchObject({ rowId: 1, offset: 0, slot: "detail:sources" });
  });

  it("they_come_before_the_fields_as_a_list_of_their_own", async () => {
    derived();
    answer([source({ kind: "row", row_id: 41, time_checked: true }), source({ kind: "not_found" })]);
    const m = await mount();
    const region = await section();
    await items();
    const fields = m.container.querySelector(".detail-fields")!;
    expect(region.compareDocumentPosition(fields) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(region.previousElementSibling).toBe(screen.getByTestId("detail-title").closest("header"));
    expect(within(region).getByRole("list")).toHaveClass("source-records");
  });

  // No grid holds a row of a replaced run, so `openRow` would lead nowhere.
  it("a_record_of_a_replaced_run_says_so_and_shows_in_the_pane", async () => {
    derived();
    const row_ids = Array.from({ length: 20 }, (_, i) => 60 + i);
    answer([
      source({ kind: "superseded", row_ids: [1041], total: 1, time_checked: true }),
      source({ kind: "superseded", row_ids: [51, 52], total: 2, time_checked: false }, { time: null }),
      source({ kind: "superseded", row_ids, total: 21, time_checked: true }),
    ]);
    const m = await mount();
    const [one, two, cut] = await items();
    expect(one).toBe("WS01 · Security 4624 · record 11 · 2026-01-05T02:40:00.0000000Z · in an earlier run that a newer one replaced: row 1,041");
    expect(two).toBe("WS01 · Security 4624 · record 11 · time not checked · in an earlier run that a newer one replaced · 2 events match: row 51, row 52");
    expect(cut).toMatch(/ replaced · the first 20 of 21 events that match: row 60, .*row 79$/);
    await m.user.click(screen.getByRole("button", { name: "row 1,041" }));
    expect(m.onShowRow).toHaveBeenLastCalledWith(1041);
    expect(m.openRow).not.toHaveBeenCalled();
  });

  it("every_other_outcome_is_said_and_opens_nothing", async () => {
    derived();
    answer([
      source({ kind: "not_found" }),
      source({ kind: "host_not_in_case" }),
      source({ kind: "log_only" }, { event_id: null, record_id: null, time: null }),
      source({ kind: "log_only" }, { channel: null, file: "SVCH0ST.EXE-1.pf", event_id: null, record_id: null, time: null }),
    ]);
    await mount();
    expect(await items()).toEqual([
      "WS01 · Security 4624 · record 11 · 2026-01-05T02:40:00.0000000Z · not found",
      "WS01 · Security 4624 · record 11 · 2026-01-05T02:40:00.0000000Z · not in this case",
      "WS01 · log Security",
      "WS01 · file SVCH0ST.EXE-1.pf",
    ]);
    expect(within(await section()).queryByRole("button")).toBeNull();
  });

  it("a_match_without_a_time_says_so", async () => {
    derived();
    answer([
      source({ kind: "row", row_id: 41, time_checked: false }, { time: null }),
      source({ kind: "several", row_ids: Array.from({ length: 20 }, (_, i) => 60 + i), total: 20, time_checked: false }, { time: null }),
    ]);
    await mount();
    const [one, many] = await items();
    expect(one).toBe("WS01 · Security 4624 · record 11 · time not checked");
    expect(many).toMatch(/ · time not checked · 20 events match: row 60, .*row 79$/);
  });

  it("a_cut_list_says_how_many_match", async () => {
    derived();
    const row_ids = Array.from({ length: 20 }, (_, i) => 60 + i);
    answer([21, 1023].map((total) => source({ kind: "several", row_ids, total, time_checked: true })));
    await mount();
    const [one, many] = await items();
    expect(one).toMatch(/ · the first 20 of 21 events that match: row 60, .*row 79$/);
    expect(many).toMatch(/ · the first 20 of 1,023 events that match: row 60, .*row 79$/);
  });

  it("a_host_that_can_be_another_is_said_and_opens_nothing", async () => {
    derived();
    answer([
      source({ kind: "host_unclear", hosts: ["WS01.corp.local", `WS01.${HOSTILE.bidi}`] }),
      source({ kind: "host_unclear", hosts: ["WS01"] }, { host: "WS01.corp.local" }),
    ]);
    await mount();
    const [several, one] = await items();
    expect(several).toMatch(/^WS01 · .* · more than one host in this case could be WS01: WS01\.corp\.local, WS01\./);
    expect(several).not.toContain("\u202E");
    expect(one).toMatch(/ · WS01 in this case could be WS01\.corp\.local or another host$/);
    expect(within(await section()).queryByRole("button")).toBeNull();
  });

  it("hostile_text_of_a_record_is_made_safe", async () => {
    derived();
    answer([source({ kind: "not_found" }, { host: HOSTILE.bidi, channel: HOSTILE.html })]);
    await mount();
    const region = await section();
    await items();
    expect(region.innerHTML).not.toContain("\u202E");
    expect(region.querySelector("img, script, b")).toBeNull();
  });

  it("show_more_reads_the_next_page", async () => {
    derived();
    const pages = [
      { items: [source({ kind: "row", row_id: 41, time_checked: true })], truncated: true },
      { items: [source({ kind: "row", row_id: 42, time_checked: true }, { record_id: 21 })], truncated: false },
    ];
    overrideCommand("source_records", (a: Args) => pages[a!.offset as number]);
    const { user } = await mount();
    await user.click(await within(await section()).findByRole("button", { name: "Show more" }));
    await waitFor(async () => expect(await items()).toHaveLength(2));
    expect((await items())[1]).toContain("record 21");
    expect(within(await section()).queryByRole("button", { name: "Show more" })).toBeNull();
  });

  it("a_late_answer_for_another_row_is_dropped", async () => {
    derived();
    const release: Record<number, () => void> = {};
    overrideCommand("source_records", (a: Args) => {
      const rowId = a!.rowId as number;
      return new Promise((r) => (release[rowId] = () => r({ items: [source({ kind: "not_found" }, { record_id: rowId * 100 })], truncated: false })));
    });
    const m = await mount({ rowId: 1 });
    expect(await section()).toHaveTextContent("Loading…");
    await waitFor(() => expect(release[1]).toBeDefined());
    const first = callsOf("source_records")[0].args!.queryId;
    m.rerender(await caseSummary("t"), 2);
    await waitFor(() => expect(release[2]).toBeDefined());
    expect(callsOf("query_cancel").some((c) => (c.args!.queryIds as string[]).includes(first as string))).toBe(true);
    release[2]();
    await waitFor(async () => expect((await items())[0]).toContain("record 200"));
    release[1]();
    await settle();
    expect(await items()).toHaveLength(1);
    expect((await items())[0]).toContain("record 200");
  });

  it("a_changed_case_is_read_again_and_the_list_stays_up_meanwhile", async () => {
    derived();
    answer([source({ kind: "host_not_in_case" })]);
    const m = await mount();
    await items();
    let release!: () => void;
    const loaded = { items: [source({ kind: "row", row_id: 41, time_checked: true })], truncated: false };
    overrideCommand("source_records", () => new Promise((r) => (release = () => r(loaded))));
    m.rerender(await caseSummary("t"), 1, 1); // the host's events were loaded
    await waitFor(() => expect(release).toBeDefined());
    expect((await items())[0]).toContain("not in this case");
    release();
    await waitFor(async () => expect((await items())[0]).not.toContain("not in this case"));
  });

  it("no_more_can_be_asked_for_while_a_read_runs", async () => {
    derived();
    const record = (n: number) => source({ kind: "row", row_id: n, time_checked: true }, { record_id: n });
    answer([record(41)], true);
    const m = await mount();
    const more = async () => within(await section()).findByRole("button", { name: "Show more" });
    expect(await more()).toBeEnabled();
    const release: (() => void)[] = [];
    overrideCommand("source_records", (a: Args) =>
      new Promise((r) => release.push(() => r({ items: [record(a!.offset === 0 ? 51 : 52)], truncated: a!.offset === 0 }))));
    m.rerender(await caseSummary("t"), 1, 1);
    await waitFor(() => expect(release).toHaveLength(1));
    // The old list is up, and its next page would not follow the new one.
    expect((await items())[0]).toContain("record 41");
    expect(await more()).toBeDisabled();
    await m.user.click(await more());
    expect(release).toHaveLength(1);
    release[0]();
    await waitFor(async () => expect((await items())[0]).toContain("record 51"));
    expect(await more()).toBeEnabled();
    // Nor while the next page is read.
    await m.user.click(await more());
    await waitFor(() => expect(release).toHaveLength(2));
    expect(await more()).toBeDisabled();
    release[1]();
    await waitFor(async () => expect(await items()).toHaveLength(2));
  });

  it("a_failure_is_said_and_reported", async () => {
    derived();
    const refused = { code: "invalid", message: "evtxtriage_events has no column EventRecordId" };
    overrideCommand("source_records", () => Promise.reject(refused));
    await mount();
    await waitFor(async () => expect(await section()).toHaveTextContent("The records could not be read."));
    expect(reported).toHaveBeenCalledWith(refused);
  });

  it("a_failed_refresh_can_be_tried_again", async () => {
    derived();
    const record = (n: number) => source({ kind: "row", row_id: n, time_checked: true }, { record_id: n });
    answer([record(41)], true);
    const m = await mount();
    const button = async (name: string) => within(await section()).findByRole("button", { name });
    expect(await button("Show more")).toBeEnabled();
    expect(within(await section()).queryByRole("button", { name: "Try again" })).toBeNull();
    overrideCommand("source_records", () => Promise.reject({ code: "io", message: "the case cannot be read" }));
    m.rerender(await caseSummary("t"), 1, 1);
    const again = await button("Try again");
    expect(await section()).toHaveTextContent("The records could not be read.");
    expect(await button("Show more")).toBeDisabled();
    // It fails again, then works.
    const before = callsOf("source_records").length;
    await m.user.click(again);
    await waitFor(() => expect(callsOf("source_records")).toHaveLength(before + 1));
    await waitFor(async () => expect(await button("Try again")).toBeEnabled());
    expect(await button("Show more")).toBeDisabled();
    answer([record(51)], true);
    await m.user.click(await button("Try again"));
    await waitFor(async () => expect((await items())[0]).toContain("record 51"));
    expect(await items()).toHaveLength(1);
    expect(callsOf("source_records").at(-1)!.args).toMatchObject({ offset: 0 });
    expect(within(await section()).queryByRole("button", { name: "Try again" })).toBeNull();
    expect(await section()).not.toHaveTextContent("could not be read");
    expect(await button("Show more")).toBeEnabled();
  });

  it("a_failed_next_page_starts_over_from_the_first", async () => {
    derived();
    const record = source({ kind: "row", row_id: 41, time_checked: true });
    overrideCommand("source_records", (a: Args) =>
      a!.offset === 0 ? { items: [record], truncated: true } : Promise.reject({ code: "io", message: "the case cannot be read" }));
    const { user } = await mount();
    const button = async (name: string) => within(await section()).findByRole("button", { name });
    await user.click(await button("Show more"));
    const again = await button("Try again");
    expect(await button("Show more")).toBeDisabled();
    await user.click(again);
    await waitFor(async () => expect(await button("Show more")).toBeEnabled());
    expect(await items()).toHaveLength(1);
  });

  it("no_other_row_asks_for_any", async () => {
    derived(false);
    const first = await mount();
    await screen.findByTestId("detail-title");
    expect(screen.queryByRole("region", { name: "Source records" })).toBeNull();
    first.unmount();
    // A removed trace took its records with it, which the banner says.
    derived(true, "removed");
    await mount();
    await screen.findByText(/^Removed:/);
    expect(screen.queryByRole("region", { name: "Source records" })).toBeNull();
    expect(callsOf("source_records")).toHaveLength(0);
  });
});
