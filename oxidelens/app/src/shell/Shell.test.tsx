import { readFileSync } from "node:fs";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CaseSummary } from "../contract/generated/CaseSummary";
import type { GridState } from "../contract/generated/GridState";
import * as dialogs from "../dialogs";
import { mockCall, setMockRecorded } from "../mock/backend";
import { callsOf, emitEvent, overrideCommand } from "../test/backend";
import { caseSummary as caseSummaryFixture, FIXTURES } from "../test/fixtures";
import { traceRelation } from "../test/traces";
import { displaySafe } from "../text";
import Shell from "./Shell";
import { storageKey } from "./tabs";

vi.mock("../dialogs", () => ({
  pickNewCasePath: vi.fn(),
  pickCaseFile: vi.fn(),
  pickRunFolder: vi.fn(),
  pickTraceFolder: vi.fn(),
  pickCsvFile: vi.fn(),
  pickRecordExportPath: vi.fn(),
}));

const shellCss = readFileSync("src/shell/shell.css", "utf8");

const HOSTILE = '<img src=x onerror=alert(1)>\u202E"; DROP';

// jsdom does not keep a scroll offset; this one does, per element, so a test can scroll and read back.
const scrollTops = new WeakMap<Element, number>();
beforeEach(() => {
  localStorage.clear();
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
afterEach(() => {
  vi.restoreAllMocks();
});

async function openRecent() {
  const user = userEvent.setup();
  render(<Shell />);
  await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
  await screen.findByRole("tab", { name: "Overview" });
  return user;
}

describe("welcome", () => {
  it("welcome_lists_recent_and_opens", async () => {
    const user = userEvent.setup();
    render(<Shell />);
    const open = await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ });
    expect(screen.getByRole("button", { name: "New case…" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Open case…" })).toBeInTheDocument();

    // Removing a recent case asks the backend, which owns the list; no whole-settings write carries it.
    await user.click(screen.getByRole("button", { name: /Remove .*acme\.case\.duckdb/ }));
    await waitFor(() => expect(callsOf("recent_remove")).toHaveLength(1));
    expect(callsOf("recent_remove")[0].args).toEqual({ path: "/cases/acme.case.duckdb" });
    expect(callsOf("settings_update")).toHaveLength(0);
    await waitFor(() => expect(screen.queryByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ })).toBeNull());
    expect(open).not.toBeInTheDocument();
  });

  it("welcome_opens_a_case", async () => {
    vi.mocked(dialogs.pickCaseFile).mockResolvedValue("/cases/picked.duckdb");
    const user = userEvent.setup();
    render(<Shell />);
    await user.click(await screen.findByRole("button", { name: "Open case…" }));
    await screen.findByRole("tab", { name: "Overview" });
    expect(callsOf("case_open")[0].args).toEqual({ path: "/cases/picked.duckdb" });
    expect(screen.queryByRole("button", { name: "Open case…" })).toBeNull(); // the welcome screen is gone
  });

  it("a_settings_write_in_flight_when_a_case_opens_keeps_the_new_recent_case", async () => {
    vi.mocked(dialogs.pickCaseFile).mockResolvedValue("/cases/second.duckdb");
    await openRecent();
    // A pane toggle's write is held until the next case has opened and put itself first in `recent`.
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    overrideCommand("settings_update", async (a) => {
      await gate;
      return mockCall("settings_update", a as Record<string, unknown>);
    });
    fireEvent.keyDown(document.body, { key: "[", ctrlKey: true });
    await waitFor(() => expect(callsOf("settings_update")).toHaveLength(1));
    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "Close case" }));
    await user.click(await screen.findByRole("button", { name: "Open case…" }));
    await screen.findByRole("tab", { name: "Overview" });
    release();
    await waitFor(async () => {
      const reply = await mockCall<{ settings: { left_pane: string } }>("settings_get");
      expect(reply.settings.left_pane).toBe("rail");
    });
    // The held write carried the older list; the backend kept its own, and the window shows it.
    const reply = await mockCall<{ settings: { recent: string[] } }>("settings_get");
    expect(reply.settings.recent).toEqual(["/cases/second.duckdb", "/cases/acme.case.duckdb"]);
    await user.click(screen.getByRole("button", { name: "Close case" }));
    const list = await screen.findByRole("list");
    expect(within(list).getAllByRole("button", { name: /^\/cases\// }).map((b) => b.textContent)).toEqual([
      "/cases/second.duckdb", "/cases/acme.case.duckdb",
    ]);
  });

  it("opens a recent case, and a new case through the save dialog with a name asked for", async () => {
    const user = await openRecent();
    expect(callsOf("case_open")[0].args).toEqual({ path: "/cases/acme.case.duckdb" });
    await user.click(screen.getByRole("button", { name: "Close case" }));
    await screen.findByRole("button", { name: "New case…" });

    vi.mocked(dialogs.pickNewCasePath).mockResolvedValue("C:\\cases\\triage-01.duckdb");
    await user.click(screen.getByRole("button", { name: "New case…" }));
    const name = await screen.findByRole("textbox", { name: "Case name" });
    expect(name).toHaveValue("triage-01");
    await user.clear(name);
    await user.type(name, "Intrusion 7");
    await user.click(screen.getByRole("button", { name: "Create" }));
    await screen.findByRole("tab", { name: "Overview" });
    expect(callsOf("case_new")[0].args).toEqual({ path: "C:\\cases\\triage-01.duckdb", name: "Intrusion 7" });
  });

  it("shows the damaged-settings note once, dismissibly", async () => {
    overrideCommand("settings_get", () => ({
      settings: {
        version: 1, theme: "dark", font_size: 12, left_pane: "open", right_pane: "open", histogram: true,
        analyst: null, recent: [], layouts: {}, colour_rules: {},
        processing: { binary: null, config: null, profile: null, output_by_case: {} },
      },
      damaged: { file: "settings.json.bad", reason: "expected value at line 1" },
    }));
    const user = userEvent.setup();
    render(<Shell />);
    const note = await screen.findByRole("status", { name: "Settings notice" });
    expect(note).toHaveTextContent("expected value at line 1");
    await user.click(within(note).getByRole("button", { name: "Dismiss" }));
    expect(screen.queryByRole("status", { name: "Settings notice" })).toBeNull();
  });
});

describe("the open case", () => {
  it("opening_a_case_shows_overview_and_datasets", async () => {
    await openRecent();
    expect(screen.getByRole("tab", { name: "Overview", selected: true })).toBeInTheDocument();
    expect(screen.getByText(/2 hosts · \d+ sources · 5\d{3} rows/)).toBeInTheDocument();
    expect(screen.getByText("analyst01")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Load run…" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Open CSV…" })).toBeInTheDocument();

    const overview = screen.getByRole("tabpanel", { name: "Overview" });
    expect(within(overview).getByRole("heading", { name: "Overview", level: 2 })).toBeInTheDocument();

    const left = screen.getByRole("complementary", { name: "Case" });
    expect(within(left).getByText("Marked rows")).toBeInTheDocument();
    expect(within(left).getByText("Suspicious")).toBeInTheDocument();
    expect(within(left).getByText("Datasets")).toBeInTheDocument();
    expect(within(left).getByText("Loose files")).toBeInTheDocument();
    expect(within(left).getByText("Saved views")).toBeInTheDocument();
    expect(within(left).getByText("Sessions")).toBeInTheDocument();
    expect(within(left).getByRole("button", { name: /mock_hayabusa/ })).toBeInTheDocument();
    // On the Overview only the pane keys are live (the grids' keys: Marks.test.tsx).
    expect(screen.getByLabelText("Keys").textContent).toBe("Ctrl+[ Ctrl+] panes");
    expect(screen.getByRole("complementary", { name: "Row detail" })).toBeInTheDocument();
  });

  it("rails_keep_mark_counts", async () => {
    await openRecent();
    fireEvent.keyDown(document.body, { key: "[", ctrlKey: true });
    const rail = await screen.findByTestId("left-rail");
    expect(rail).toHaveStyle({ width: "26px" });
    expect(within(rail).getByText("3")).toBeInTheDocument(); // the Suspicious count
    expect(within(rail).getByRole("button", { name: "Expand left pane" })).toBeInTheDocument();
    expect(screen.queryByRole("complementary", { name: "Case" })).toBeNull();
    await waitFor(() => expect(callsOf("settings_update")).toHaveLength(1));
    const saved = (callsOf("settings_update")[0].args as { settings: Record<string, unknown> }).settings;
    expect(saved.left_pane).toBe("rail");
    expect(saved.right_pane).toBe("open");
    expect(saved.recent).toEqual(["/cases/acme.case.duckdb"]);

    fireEvent.keyDown(document.body, { key: "[", ctrlKey: true });
    await screen.findByRole("complementary", { name: "Case" });
    expect(screen.queryByTestId("left-rail")).toBeNull();
    await waitFor(() => expect(callsOf("settings_update")).toHaveLength(2));
    expect((callsOf("settings_update")[1].args as { settings: { left_pane: string } }).settings.left_pane).toBe("open");

    fireEvent.keyDown(document.body, { key: "]", ctrlKey: true });
    const right = await screen.findByTestId("right-rail");
    expect(right).toHaveStyle({ width: "26px" });
    await userEvent.setup().click(within(right).getByRole("button", { name: "Expand right pane" }));
    await screen.findByRole("complementary", { name: "Row detail" });
  });

  it("keys_are_inactive_in_inputs", async () => {
    await openRecent();
    const input = document.createElement("input");
    document.body.appendChild(input);
    input.focus();
    fireEvent.keyDown(input, { key: "[", ctrlKey: true });
    fireEvent.keyDown(input, { key: "]", ctrlKey: true });
    expect(screen.queryByTestId("left-rail")).toBeNull();
    expect(screen.queryByTestId("right-rail")).toBeNull();
    expect(callsOf("settings_update")).toHaveLength(0);
    input.remove();
  });

  it("toggle_persists", async () => {
    const user = await openRecent();
    await user.click(within(screen.getByRole("complementary", { name: "Case" })).getByRole("button", { name: /mock_events/ }));
    const toggle = await screen.findByRole("button", { name: "Histogram" });
    expect(toggle).toHaveAttribute("aria-pressed", "true");
    expect(await screen.findByRole("region", { name: "Histogram" })).toBeInTheDocument();
    await user.click(toggle);
    // shown at once, written through the settings queue
    expect(screen.queryByRole("region", { name: "Histogram" })).toBeNull();
    expect(screen.getByRole("button", { name: "Histogram" })).toHaveAttribute("aria-pressed", "false");
    await waitFor(() => expect(callsOf("settings_update")).toHaveLength(1));
    expect((callsOf("settings_update")[0].args as { settings: { histogram: boolean } }).settings.histogram).toBe(false);
    await user.click(screen.getByRole("button", { name: "Histogram" }));
    await waitFor(() => expect(callsOf("settings_update")).toHaveLength(2));
    expect((callsOf("settings_update")[1].args as { settings: { histogram: boolean } }).settings.histogram).toBe(true);
    expect(await screen.findByRole("region", { name: "Histogram" })).toBeInTheDocument();
  });

  it("opens dataset tabs that close and move with the keyboard", async () => {
    const user = await openRecent();
    await user.click(within(screen.getByRole("complementary", { name: "Case" })).getByRole("button", { name: /mock_events/ }));
    await screen.findByRole("tab", { name: /mock_events/, selected: true });
    await user.click(within(screen.getByRole("complementary", { name: "Case" })).getByRole("button", { name: /mock_hayabusa/ }));
    const hay = await screen.findByRole("tab", { name: /mock_hayabusa/, selected: true });
    hay.focus();
    await user.keyboard("{ArrowLeft}");
    expect(screen.getByRole("tab", { name: /mock_events/, selected: true })).toHaveFocus();
    await user.keyboard("{Home}");
    expect(screen.getByRole("tab", { name: "Overview", selected: true })).toHaveFocus();
    expect(screen.getByRole("tab", { name: "Overview" })).not.toHaveAccessibleName(/Close/);
    await user.click(screen.getByRole("button", { name: /Close mock_hayabusa/ }));
    expect(screen.queryByRole("tab", { name: /mock_hayabusa/ })).toBeNull();
  });

  it("tabs_persist_per_case_and_survive_throwing_storage", async () => {
    const recent = /^\/cases\/acme\.case\.duckdb$/;
    const caseList = () => within(screen.getByRole("complementary", { name: "Case" }));
    const user = await openRecent();
    await user.click(caseList().getByRole("button", { name: /mock_hayabusa/ }));
    await screen.findByRole("tab", { name: /mock_hayabusa/, selected: true });
    const key = storageKey(MOCK_CASE_ID);
    await waitFor(() => expect(localStorage.getItem(key)).toContain("mock_hayabusa"));

    // A scroll offset reported by the tab's panel is saved with the tabs.
    const panel = screen.getByRole("tabpanel", { name: /mock_hayabusa/ });
    panel.scrollTop = 420;
    fireEvent.scroll(panel);
    await waitFor(() => expect(JSON.parse(localStorage.getItem(key)!).scroll).toEqual({ "dataset:mock_hayabusa": 420 }));

    // A second case id keeps its own tabs and knows nothing of the first one's.
    await user.click(screen.getByRole("button", { name: "Close case" }));
    const base = caseSummaryFixture();
    const other: CaseSummary = {
      ...base,
      case_id: "fedcba9876543210fedcba9876543210",
      relations: [{ ...base.relations[0], name: "mock_events", rows: 5 }, { ...base.relations[0], name: "mock_hayabusa", rows: 3 }],
    };
    let useOther = true;
    overrideCommand("case_open", (a) => (useOther ? other : mockCall("case_open", a as Record<string, unknown>)));
    await user.click(await screen.findByRole("button", { name: recent }));
    await screen.findByRole("tab", { name: "Overview", selected: true });
    expect(screen.queryByRole("tab", { name: /mock_hayabusa/ })).toBeNull();
    await user.click(caseList().getByRole("button", { name: /mock_events/ }));
    await screen.findByRole("tab", { name: /mock_events/, selected: true });
    const otherKey = storageKey(other.case_id);
    await waitFor(() => expect(localStorage.getItem(otherKey)).toContain("mock_events"));
    expect(localStorage.getItem(otherKey)).not.toContain("mock_hayabusa");
    expect(localStorage.getItem(key)).toContain("mock_hayabusa");
    expect(localStorage.getItem(key)).not.toContain("mock_events");

    // The first case comes back with its tab, the tab active, and the scroll offset put back on the panel.
    useOther = false;
    await user.click(screen.getByRole("button", { name: "Close case" }));
    await user.click(await screen.findByRole("button", { name: recent }));
    await screen.findByRole("tab", { name: /mock_hayabusa/, selected: true });
    expect(screen.getByRole("tabpanel", { name: /mock_hayabusa/ }).scrollTop).toBe(420);

    // Storage that throws on every call costs only the memory of the tabs.
    await user.click(screen.getByRole("button", { name: "Close case" }));
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("denied");
    });
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("denied");
    });
    await user.click(await screen.findByRole("button", { name: recent }));
    await screen.findByRole("tab", { name: "Overview", selected: true });
    expect(screen.queryByRole("tab", { name: /mock_hayabusa/ })).toBeNull();
    await user.click(caseList().getByRole("button", { name: /mock_events/ }));
    await screen.findByRole("tab", { name: /mock_events/, selected: true });
    fireEvent.scroll(screen.getByRole("tabpanel", { name: /mock_events/ }));
    expect(screen.getByRole("tab", { name: /mock_events/, selected: true })).toBeInTheDocument();
  });

  it("serialises settings writes: two quick pane changes, the first write slow, both end up saved", async () => {
    await openRecent();
    let first = true;
    overrideCommand("settings_update", async (a) => {
      if (first) {
        first = false;
        await new Promise((r) => setTimeout(r, 60));
      }
      return mockCall("settings_update", a as Record<string, unknown>);
    });
    fireEvent.keyDown(document.body, { key: "[", ctrlKey: true });
    fireEvent.keyDown(document.body, { key: "]", ctrlKey: true });
    await screen.findByTestId("left-rail");
    await screen.findByTestId("right-rail");
    await waitFor(() => expect(callsOf("settings_update")).toHaveLength(2));
    await new Promise((r) => setTimeout(r, 100));
    const reply = await mockCall<{ settings: { left_pane: string; right_pane: string } }>("settings_get");
    expect(reply.settings.left_pane).toBe("rail");
    expect(reply.settings.right_pane).toBe("rail");
    // The second write was built after the first one's reply, so it carries both changes.
    const second = (callsOf("settings_update")[1].args as { settings: { left_pane: string; right_pane: string } }).settings;
    expect([second.left_pane, second.right_pane]).toEqual(["rail", "rail"]);
    expect(screen.getByTestId("left-rail")).toBeInTheDocument();
    expect(screen.getByTestId("right-rail")).toBeInTheDocument();
  });

  it("a layout save while a pane toggle is in flight: both changes persist through the real queue", async () => {
    const user = await openRecent();
    await user.click(within(screen.getByRole("complementary", { name: "Case" })).getByRole("button", { name: /mock_events/ }));
    await screen.findByRole("tab", { name: /mock_events/, selected: true });
    const grip = await screen.findByRole("separator", { name: "Resize Channel" });
    let first = true;
    overrideCommand("settings_update", async (a) => {
      if (first) {
        first = false;
        await new Promise((r) => setTimeout(r, 500)); // the pane write is still running when the layout is ready to save
      }
      return mockCall("settings_update", a as Record<string, unknown>);
    });
    fireEvent.keyDown(document.body, { key: "]", ctrlKey: true });
    fireEvent.mouseDown(grip, { clientX: 0 });
    fireEvent.mouseMove(document, { clientX: 70 });
    fireEvent.mouseUp(document, { clientX: 70 });
    await waitFor(() => expect(callsOf("settings_update")).toHaveLength(2), { timeout: 3000 });
    await new Promise((r) => setTimeout(r, 100));
    const reply = await mockCall<{ settings: { right_pane: string; layouts: Record<string, { widths: Record<string, number> }> } }>("settings_get");
    expect(reply.settings.right_pane).toBe("rail");
    expect(reply.settings.layouts.mock_events.widths.Channel).toBe(230);
    // The second write was built from the first one's reply plus the queued layout, so it carries both.
    const second = (callsOf("settings_update")[1].args as { settings: { right_pane: string; layouts: Record<string, unknown> } }).settings;
    expect(second.right_pane).toBe("rail");
    expect(Object.keys(second.layouts)).toEqual(["mock_events"]);
  });

  it("ignores a saved tab list that is garbage or names a dataset the case lacks", async () => {
    localStorage.setItem(storageKey(caseSummaryId()), '{"v":1,"tabs":[{"relation":"gone"},7,null],"active":"dataset:gone","scroll":{"a":"x"}}');
    await openRecent();
    expect(screen.getByRole("tab", { name: "Overview", selected: true })).toBeInTheDocument();
    expect(screen.getAllByRole("tab")).toHaveLength(7); // the Overview, the four pinned sheets, the Review and Processing tabs
  });

  it("case_changed_rereads_without_losing_tabs", async () => {
    const user = await openRecent();
    await user.click(within(screen.getByRole("complementary", { name: "Case" })).getByRole("button", { name: /mock_hayabusa/ }));
    await screen.findByRole("tab", { name: /mock_hayabusa/, selected: true });
    const before = callsOf("case_summary").length;

    const base = caseSummaryFixture();
    const next: CaseSummary = {
      ...base,
      case_id: MOCK_CASE_ID,
      mark_counts: { ...base.mark_counts, suspicious: 9 },
      relations: [
        { ...base.relations[0], name: "mock_events", rows: 123 },
        { ...base.relations[0], name: "mock_hayabusa", rows: 45 },
        { ...base.relations[0], name: "added_later", rows: 6 },
      ],
    };
    overrideCommand("case_summary", () => next);
    act(() => emitEvent("case-changed", { kinds: ["sources"], generation: 50 }));

    await waitFor(() => expect(screen.getByText(/2 hosts · \d+ sources · 174 rows/)).toBeInTheDocument());
    expect(callsOf("case_summary").length).toBeGreaterThan(before);
    expect(callsOf("sessions").length).toBeGreaterThan(1);
    expect(within(screen.getByRole("complementary", { name: "Case" })).getByRole("button", { name: /added_later/ })).toBeInTheDocument();
    expect(within(screen.getByRole("complementary", { name: "Case" })).getByText("9")).toBeInTheDocument();
    // The tab strip is untouched: both tabs, and the same one active.
    expect(screen.getByRole("tab", { name: /mock_hayabusa/, selected: true })).toBeInTheDocument();
    expect(screen.getAllByRole("tab")).toHaveLength(8);
  });
});

describe("a late answer across a case switch", () => {
  /** Closes the case shown and opens a second, distinct one; resolves once the second is the one shown. */
  async function switchCase(user: ReturnType<typeof userEvent.setup>) {
    vi.mocked(dialogs.pickCaseFile).mockResolvedValue("/cases/second.duckdb");
    await user.click(screen.getByRole("button", { name: "Close case" }));
    const second: CaseSummary = { ...caseSummaryFixture(), case_id: "fedcba9876543210fedcba9876543210", name: "second-case" };
    overrideCommand("case_open", () => second);
    await user.click(await screen.findByRole("button", { name: "Open case…" }));
    await screen.findByRole("tab", { name: "Overview" });
    expect(document.querySelector(".case-name")).toHaveTextContent("second-case");
  }

  it.each(["no_case", "the first case's summary"])("a_summary_answer_held_across_a_case_switch_is_not_drawn (%s)", async (answer) => {
    const user = await openRecent();
    // The first case changes; its summary read is held until the analyst has closed it and opened another case.
    let settle!: () => void;
    const first = caseSummaryFixture();
    overrideCommand(
      "case_summary",
      () =>
        new Promise((resolve, reject) => {
          settle = () => (answer === "no_case" ? reject({ code: "no_case", message: "no case is open" }) : resolve({ ...first, name: "first-case-late" }));
        }),
    );
    act(() => emitEvent("case-changed", { kinds: ["records"], generation: 80 }));
    await waitFor(() => expect(callsOf("case_summary").some((c) => (c.args as { slot: string }).slot === "shell:summary")).toBe(true));
    const held = settle;
    await switchCase(user);
    await act(async () => {
      held();
      await new Promise((r) => setTimeout(r, 30));
    });
    // The second case stays: a late no_case does not close it, and a late summary does not replace it.
    expect(screen.getByRole("tab", { name: "Overview" })).toBeInTheDocument();
    expect(document.querySelector(".case-name")).toHaveTextContent("second-case");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it.each([
    ["interrupted", "the query was cancelled"],
    ["refused", "that path is inside a loaded source"],
  ])("an_export_answer_held_across_a_case_switch_is_not_drawn (%s)", async (code, message) => {
    vi.mocked(dialogs.pickRecordExportPath).mockResolvedValue("/out/r.md");
    let settle!: () => void;
    overrideCommand(
      "export_report",
      () =>
        new Promise((_, reject) => {
          settle = () => reject({ code, message });
        }),
    );
    const user = await openRecent();
    await user.click(screen.getByRole("button", { name: "Export" }));
    await user.click(screen.getByRole("button", { name: "report" }));
    await waitFor(() => expect(callsOf("export_report")).toHaveLength(1));
    const held = settle;
    await switchCase(user);
    await act(async () => {
      held();
      await new Promise((r) => setTimeout(r, 30));
    });
    // The first case's export ended: nothing about it is shown in the second.
    expect(screen.queryByText("Export cancelled.")).toBeNull();
    expect(screen.queryByText(message)).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
    expect(document.querySelector(".case-name")).toHaveTextContent("second-case");
  });
});

describe("pinned sheet tabs", () => {
  const SHEETS = ["Timeline", "Hosts", "Accounts", "IOCs"];

  it("sheet_tabs_are_pinned_and_counted", async () => {
    const user = await openRecent();
    const names = () => screen.getAllByRole("tab").map((t) => t.textContent);
    // After Overview, in order, each with the number its list holds (the mock case seeds records).
    const want = async (q: object) =>
      (await mockCall<{ items: unknown[] }>("records_list", { queryId: "c", slot: "c", query: q, limit: 1000, offset: 0 })).items.length;
    const hosts = await want({ kind: "host" });
    const accounts = await want({ kind: "account" });
    const iocs = await want({ kind: "ioc", ioc_type: null, tool: null, text: null });
    const entries = (await mockCall<{ items: unknown[] }>("entries_list", { queryId: "c", slot: "c", query: { status: [], host: null, tactic: null, text: null, row: null, order: null }, limit: 1000, offset: 0 })).items.length;
    expect(hosts).toBeGreaterThan(0);
    const waiting = (await mockCall<{ total: number }>("review_counts", { queryId: "c", slot: "c" })).total;
    await waitFor(() => expect(names()).toEqual(["Overview", `Timeline ${entries}`, `Hosts ${hosts}`, `Accounts ${accounts}`, `IOCs ${iocs}`, `Review · ${waiting}`, "Processing"]));

    // Never closed: no close button, and Delete on the focused tab does nothing.
    for (const n of SHEETS) expect(screen.queryByRole("button", { name: new RegExp(`^Close ${n}`) })).toBeNull();
    const tl = screen.getByRole("tab", { name: /^Timeline/ });
    await user.click(tl);
    expect(tl).toHaveAttribute("aria-selected", "true");
    await user.keyboard("{Delete}");
    expect(screen.getAllByRole("tab")).toHaveLength(7);
    const review = screen.getByRole("tab", { name: /^Review/ });
    await user.click(review);
    await user.keyboard("{Delete}");
    expect(screen.getAllByRole("tab")).toHaveLength(7);
    expect(screen.queryByRole("button", { name: /^Close Review/ })).toBeNull();
    await user.click(screen.getByRole("tab", { name: "Processing" }));
    await user.keyboard("{Delete}");
    expect(screen.getAllByRole("tab")).toHaveLength(7);
    expect(screen.queryByRole("button", { name: /^Close Processing/ })).toBeNull();
    // Dataset tabs follow the pinned ones.
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    await user.click(within(screen.getByRole("complementary", { name: "Case" })).getByRole("button", { name: /mock_hayabusa/ }));
    await screen.findByRole("tab", { name: /mock_hayabusa/, selected: true });
    expect(names().at(-1)).toMatch(/mock_hayabusa/);
  });

  it("recounts on case-changed, and a late answer for the old read is not drawn", async () => {
    await openRecent();
    await waitFor(() => expect(screen.getByRole("tab", { name: /^Hosts \d/ })).toBeInTheDocument());
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => (release = r));
    overrideCommand("records_list", async (a) => {
      const q = a?.query as { kind: string };
      if (q.kind === "host") await gate;
      return { items: q.kind === "host" ? [{}, {}, {}, {}, {}, {}, {}] : [], truncated: false };
    });
    act(() => emitEvent("case-changed", { kinds: ["records"], generation: 60 }));
    overrideCommand("records_list", (a) => ({ items: (a?.query as { kind: string }).kind === "host" ? [{}, {}] : [], truncated: false }));
    act(() => emitEvent("case-changed", { kinds: ["records"], generation: 61 }));
    await waitFor(() => expect(screen.getByRole("tab", { name: "Hosts 2" })).toBeInTheDocument());
    release();
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.getByRole("tab", { name: "Hosts 2" })).toBeInTheDocument();
  });

  it("a recount keeps the old number until it answers, a failed one leaves none, and unmounting cancels what is in flight", async () => {
    const user = userEvent.setup();
    const { unmount } = render(<Shell />);
    await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
    const hosts = await waitFor(() => screen.getByRole("tab", { name: /^Hosts \d/ }));
    const before = hosts.textContent;
    // Hold the next host read, so the recount is pending: the old number stays until the answer comes.
    let fail: (e: unknown) => void = () => {};
    overrideCommand("records_list", (a) => {
      if ((a?.query as { kind: string }).kind !== "host") return { items: [], truncated: false };
      return new Promise((_, rej) => (fail = rej));
    });
    act(() => emitEvent("case-changed", { kinds: ["records"], generation: 70 }));
    await waitFor(() => expect(screen.getByRole("tab", { name: "Accounts 0" })).toBeInTheDocument());
    expect(screen.getByRole("tab", { name: /^Hosts \d/ }).textContent).toBe(before); // no blank while it is pending
    act(() => fail({ code: "io", message: "boom" }));
    await waitFor(() => expect(screen.getByRole("tab", { name: "Hosts" })).toBeInTheDocument()); // the failed one goes
    // A recount still in flight when the shell goes away is cancelled.
    act(() => emitEvent("case-changed", { kinds: ["records"], generation: 71 }));
    await waitFor(() => expect(callsOf("records_list").length).toBeGreaterThan(8));
    const cancels = callsOf("query_cancel").length;
    unmount();
    expect(callsOf("query_cancel").length).toBeGreaterThan(cancels);
  });
});

describe("loading", () => {
  it("load_errors_show_code_and_message", async () => {
    const user = await openRecent();
    vi.mocked(dialogs.pickRunFolder).mockResolvedValue("D:\\runs\\Processed-1");
    overrideCommand("load_run", () => Promise.reject({ code: "refused", message: "already in this case" }));
    await user.click(screen.getByRole("button", { name: "Load run…" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("refused: already in this case");
    expect(callsOf("load_run")[0].args).toEqual({ path: "D:\\runs\\Processed-1" });
  });

  it("a_refusal_is_cleared_when_another_tab_is_picked", async () => {
    const user = await openRecent();
    vi.mocked(dialogs.pickRunFolder).mockResolvedValue("D:\runs\Processed-1");
    overrideCommand("load_run", () => Promise.reject({ code: "refused", message: "already in this case" }));
    await user.click(screen.getByRole("button", { name: "Load run…" }));
    await screen.findByRole("alert");
    // Picking the tab already shown keeps it; another tab clears it.
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    expect(screen.getByRole("alert")).toHaveTextContent("already in this case");
    await user.click(screen.getByRole("tab", { name: /^Timeline/ }));
    await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  });

  const report = (warnings: string[]) => ({ source_id: 3, relations: [], superseded: [], warnings, skipped: [] });
  const notices = () => screen.findByRole("region", { name: "Load notices" });

  it("the_dataset_list_opens_a_trace_with_its_routine_rows_hidden_by_a_chip_and_a_row_link_without", async () => {
    setMockRecorded([...FIXTURES.overview_relations(), traceRelation(), traceRelation("trace_actions")]);
    const user = await openRecent();
    const lastChips = () => (callsOf("grid_page").at(-1)!.args as { state: GridState }).state.chips;
    const list = screen.getByRole("complementary", { name: "Case" });
    const filters = () => within(screen.getByRole("tabpanel")).getByRole("region", { name: "Filters" });
    await user.click(within(list).getByRole("button", { name: /trace_sessions/ }));
    await waitFor(() => expect(lastChips().map((c) => c.label)).toEqual(["Routine hidden"]));

    // Removed, it stays away when the list is used again and the tab is shown again.
    await user.click(within(filters()).getByRole("button", { name: "Remove filter Routine hidden" }));
    await waitFor(() => expect(lastChips()).toEqual([]));
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    await user.click(within(list).getByRole("button", { name: /trace_sessions/ }));
    expect(within(filters()).queryByText("Routine hidden")).toBeNull();

    // A row opened from a find's list: its dataset opens with nothing hidden.
    await user.click(screen.getByRole("button", { name: "Find…" }));
    const box = await screen.findByRole("textbox", { name: "Find value" });
    await user.type(box, "machine account{Enter}");
    await user.click(await screen.findByRole("button", { name: "Open all hits as one time-ordered tab" }));
    const hits = await screen.findAllByRole("button", { name: "open" });
    await user.click(hits[0]);
    await screen.findByRole("tab", { name: "trace_actions", selected: true });
    await waitFor(() => expect((callsOf("grid_page").at(-1)!.args as { state: GridState }).state.relation).toBe("trace_actions"));
    expect(callsOf("grid_page").map((c) => (c.args as { state: GridState }).state).filter((s) => s.relation === "trace_actions" && s.chips.length > 0)).toEqual([]);
    expect(within(filters()).queryByText("Routine hidden")).toBeNull();
  });

  it("load_trace_names_each_trace_that_needs_a_look_and_why", async () => {
    const user = await openRecent();
    vi.mocked(dialogs.pickTraceFolder).mockResolvedValue("/out/trace");
    overrideCommand("load_trace", () => Promise.resolve({
      loaded: [
        { trace: "WS01-1", folder: "WS01-1", report: report([]) },
        { trace: "WS02-1 (2)", folder: "WS02-1", report: report([`new to this case: ${HOSTILE}`]) },
      ],
      already: ["WS03-1"],
      failed: [{ trace: HOSTILE, reason: "invalid: sessions.csv has 1 row" }],
    }));
    const load = screen.getByRole("button", { name: "Load trace…" });
    expect(load.previousElementSibling).toHaveTextContent("Load run…");
    await user.click(load);
    const bar = await notices();
    expect(callsOf("load_trace").map((c) => c.args)).toEqual([{ path: "/out/trace" }]);
    expect(within(bar).getByRole("alert")).toHaveTextContent(`Trace ${displaySafe(HOSTILE)} was not loaded: invalid: sessions.csv has 1 row`);
    expect(within(bar).getAllByRole("status").map((n) => n.textContent)).toEqual([
      "Trace WS03-1 was already in the case.",
      `Trace WS02-1 (2): new to this case: ${displaySafe(HOSTILE)}`,
    ]);
    expect(bar.querySelector("img")).toBeNull();
    expect(bar.textContent).not.toContain("WS01-1");

    // It stays when the analyst looks at another tab, and goes when dismissed.
    await user.click(screen.getByRole("tab", { name: /^Timeline/ }));
    await user.click(within(bar).getByRole("button", { name: "Dismiss load notices" }));
    expect(screen.queryByRole("region", { name: "Load notices" })).toBeNull();
  });

  it("a_trace_that_loads_without_a_warning_shows_no_notice", async () => {
    const user = await openRecent();
    vi.mocked(dialogs.pickTraceFolder).mockResolvedValue("/out/trace/WS01-1");
    await user.click(screen.getByRole("button", { name: "Load trace…" }));
    await waitFor(() => expect(callsOf("load_trace")).toHaveLength(1));
    await waitFor(() => expect(screen.getByRole("button", { name: "Load trace…" })).toBeEnabled());
    expect(screen.queryByRole("region", { name: "Load notices" })).toBeNull();
  });

  it("the_warnings_of_a_run_are_shown_until_the_next_load", async () => {
    const user = await openRecent();
    vi.mocked(dialogs.pickRunFolder).mockResolvedValue("D:\\runs\\Processed-1");
    const warning = "1 trace in D:\\runs\\Processed-1\\trace is not in the case: WS01-1";
    overrideCommand("load_run", () => Promise.resolve(report([warning])));
    await user.click(screen.getByRole("button", { name: "Load run…" }));
    expect(within(await notices()).getByRole("status")).toHaveTextContent(`Run Processed-1: ${warning}`);

    // Cancelling the next pick keeps it; a load replaces it.
    vi.mocked(dialogs.pickTraceFolder).mockResolvedValueOnce(null).mockResolvedValue("/out/trace");
    await user.click(screen.getByRole("button", { name: "Load trace…" }));
    expect(await notices()).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Load trace…" }));
    await waitFor(() => expect(screen.queryByRole("region", { name: "Load notices" })).toBeNull());
  });

  it("the_warnings_of_a_loose_file_are_shown", async () => {
    const user = await openRecent();
    vi.mocked(dialogs.pickCsvFile).mockResolvedValue("/x/fw.csv");
    const warning = 'column "_ox_row" renamed "_ox_row_2"';
    overrideCommand("load_file", () => Promise.resolve(report([warning])));
    await user.click(screen.getByRole("button", { name: "Open CSV…" }));
    expect(within(await notices()).getByRole("status")).toHaveTextContent(`File fw.csv: ${warning}`);
  });

  const reopen = async (user: Awaited<ReturnType<typeof openRecent>>) => {
    await user.click(screen.getByRole("button", { name: "Close case" }));
    await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
    await screen.findByRole("tab", { name: "Overview" });
  };

  it("a_notice_does_not_outlive_its_case", async () => {
    const user = await openRecent();
    vi.mocked(dialogs.pickRunFolder).mockResolvedValue("/x/run-1");
    overrideCommand("load_run", () => Promise.resolve(report(["a warning"])));
    await user.click(screen.getByRole("button", { name: "Load run…" }));
    await notices();
    await reopen(user);
    expect(screen.queryByRole("region", { name: "Load notices" })).toBeNull();
  });

  it("a_report_that_arrives_after_its_case_was_closed_shows_nothing", async () => {
    const user = await openRecent();
    vi.mocked(dialogs.pickRunFolder).mockResolvedValue("/x/run-1");
    let answer: (r: ReturnType<typeof report>) => void = () => {};
    overrideCommand("load_run", () => new Promise((resolve) => { answer = resolve; }));
    await user.click(screen.getByRole("button", { name: "Load run…" }));
    await waitFor(() => expect(callsOf("load_run")).toHaveLength(1));
    await reopen(user);
    await act(async () => answer(report(["a warning"])));
    await waitFor(() => expect(screen.getByRole("button", { name: "Load run…" })).toBeEnabled()); // the answer was taken
    expect(screen.queryByRole("region", { name: "Load notices" })).toBeNull();
  });

  it("the_list_of_notices_scrolls_and_the_dismiss_button_stays", () => {
    const rule = (selector: string) => shellCss.match(new RegExp(`(^|\\n)${selector}\\s*\\{[^}]*\\}`))?.[0] ?? "";
    expect(rule("\\.load-notices")).not.toMatch(/overflow|max-height/);
    expect(rule("\\.load-notices \\.view-notices-body")).toMatch(/max-height: 30vh; overflow: auto/);
  });

  it("shows the job's progress line while a load runs and clears it after", async () => {
    const user = await openRecent();
    vi.mocked(dialogs.pickCsvFile).mockResolvedValue("D:\\x\\loose.csv");
    await user.click(screen.getByRole("button", { name: "Open CSV…" }));
    await waitFor(() => expect(callsOf("load_file")).toHaveLength(1));
    expect(callsOf("load_file")[0].args).toEqual({ path: "D:\\x\\loose.csv", options: null });
    await waitFor(() => expect(screen.queryByTestId("progress")).toBeEmptyDOMElement());
    act(() => emitEvent("job-started", { kind: "load_file", label: "loose.csv" }));
    expect(screen.getByTestId("progress")).toHaveTextContent("Loading loose.csv…");
    act(() => emitEvent("job-finished", { kind: "load_file", ok: true, message: null }));
    expect(screen.getByTestId("progress")).toBeEmptyDOMElement();
  });
});

describe("export menu", () => {
  const KINDS = [
    ["timeline CSV", "export_timeline"],
    ["XLSX workbook", "export_workbook"],
    ["report", "export_report"],
  ] as const;

  it("export_menu_writes_each_kind", async () => {
    for (const [item, command] of KINDS) {
      vi.mocked(dialogs.pickRecordExportPath).mockReset();
      vi.mocked(dialogs.pickRecordExportPath).mockResolvedValue(`/out/${command}`);
      const user = await openRecent();
      await user.click(screen.getByRole("button", { name: "Export" }));
      await user.click(within(await screen.findByRole("dialog", { name: "Export case record" })).getByRole("button", { name: item }));
      await waitFor(() => expect(callsOf(command)).toHaveLength(1));
      expect(callsOf(command)[0].args).toMatchObject({ path: `/out/${command}` });
      act(() => emitEvent("job-started", { kind: "export", label: `${command}.out` }));
      expect(screen.getByTestId("progress")).toHaveTextContent(`Exporting ${command}.out…`);
      act(() => emitEvent("job-finished", { kind: "export", ok: true, message: null }));
      expect(screen.getByTestId("progress")).toBeEmptyDOMElement();
      expect(vi.mocked(dialogs.pickRecordExportPath).mock.calls[0][0]).toBe(command.replace("export_", ""));
      cleanup();
    }
  });

  it("export_menu_shows_the_job_and_offers_cancel", async () => {
    vi.mocked(dialogs.pickRecordExportPath).mockResolvedValue("/out/case.xlsx");
    let finish: (e: unknown) => void = () => {};
    overrideCommand("export_workbook", () => {
      emitEvent("job-started", { kind: "export", label: "case.xlsx" });
      return new Promise((_, reject) => {
        finish = reject;
      });
    });
    const user = await openRecent();
    await user.click(screen.getByRole("button", { name: "Export" }));
    await user.click(screen.getByRole("button", { name: "XLSX workbook" }));
    expect(await screen.findByTestId("progress")).toHaveTextContent("Exporting case.xlsx…");
    await user.click(screen.getByRole("button", { name: "Cancel export" }));
    await waitFor(() => expect(callsOf("query_cancel")).toHaveLength(1));
    act(() => {
      emitEvent("job-finished", { kind: "export", ok: false, message: null });
      finish({ code: "interrupted", message: "the query was cancelled" });
    });
    expect(await screen.findByText("Export cancelled.")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();
    await waitFor(() => expect(screen.queryByRole("button", { name: "Cancel export" })).toBeNull());
  });

  it("a_cancel_note_does_not_follow_the_analyst_into_the_next_case", async () => {
    vi.mocked(dialogs.pickRecordExportPath).mockResolvedValue("/out/r.md");
    vi.mocked(dialogs.pickCaseFile).mockResolvedValue("/cases/second.duckdb");
    overrideCommand("export_report", () => Promise.reject({ code: "interrupted", message: "the query was cancelled" }));
    const user = await openRecent();
    await user.click(screen.getByRole("button", { name: "Export" }));
    await user.click(screen.getByRole("button", { name: "report" }));
    expect(await screen.findByText("Export cancelled.")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Close case" }));
    const second: CaseSummary = { ...caseSummaryFixture(), case_id: "fedcba9876543210fedcba9876543210", name: "second-case" };
    overrideCommand("case_open", () => second);
    await user.click(await screen.findByRole("button", { name: "Open case…" }));
    await screen.findByRole("tab", { name: "Overview" });
    expect(document.querySelector(".case-name")).toHaveTextContent("second-case"); // the second case is the one shown
    expect(screen.queryByText("Export cancelled.")).toBeNull();
  });

  it.each(["superseded", "no_case"])("an_export_answering_%s_shows_nothing", async (code) => {
    vi.mocked(dialogs.pickRecordExportPath).mockResolvedValue("/out/r.md");
    overrideCommand("export_report", () => Promise.reject({ code, message: "gone" }));
    const user = await openRecent();
    await user.click(screen.getByRole("button", { name: "Export" }));
    await user.click(screen.getByRole("button", { name: "report" }));
    await waitFor(() => expect(callsOf("export_report")).toHaveLength(1));
    await waitFor(() => expect(screen.getByRole("button", { name: "Export" })).toBeEnabled());
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByText("Export cancelled.")).toBeNull();
    expect(screen.queryByText("gone")).toBeNull();
  });

  it("a_refused_path_shows_the_reason", async () => {
    vi.mocked(dialogs.pickRecordExportPath).mockResolvedValue("/cases/acme.case.duckdb");
    overrideCommand("export_report", () => Promise.reject({ code: "refused", message: "that path is the case file" }));
    const user = await openRecent();
    await user.click(screen.getByRole("button", { name: "Export" }));
    await user.click(screen.getByRole("button", { name: "report" }));
    const alert = await screen.findByRole("alert");
    expect(alert).toHaveTextContent("that path is the case file");
    expect(alert).not.toHaveTextContent("refused");
    expect(screen.getByRole("button", { name: "Export" })).toBeEnabled();
  });

  it("a_cancelled_save_dialog_runs_nothing", async () => {
    vi.mocked(dialogs.pickRecordExportPath).mockResolvedValue(null);
    const user = await openRecent();
    await user.click(screen.getByRole("button", { name: "Export" }));
    await user.click(screen.getByRole("button", { name: "timeline CSV" }));
    await waitFor(() => expect(dialogs.pickRecordExportPath).toHaveBeenCalled());
    expect(callsOf("export_timeline")).toHaveLength(0);
  });
});

describe("untrusted names", () => {
  it("hostile_relation_and_host_names_render_as_text", async () => {
    const base = caseSummaryFixture();
    const hostile: CaseSummary = {
      ...base,
      name: HOSTILE,
      hosts: [HOSTILE],
      relations: [{ ...base.relations[0], name: HOSTILE, hosts: [HOSTILE, "WS01"] }, { ...base.relations[0], name: "plain", kind: "file" }],
    };
    overrideCommand("case_open", () => hostile);
    overrideCommand("case_summary", () => hostile);
    const user = userEvent.setup();
    render(<Shell />);
    await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
    await screen.findByRole("tab", { name: "Overview" });
    await user.click(within(screen.getByRole("complementary", { name: "Case" })).getByRole("button", { name: new RegExp("img src=x") }));
    await screen.findByRole("tab", { name: /img src=x/, selected: true });

    expect(document.querySelector("img")).toBeNull();
    expect(document.body.innerHTML).not.toContain("<img");
    // The top bar, the left pane and the tab (the Overview draws the engine's reads: overview/Overview.test.tsx).
    expect(screen.getAllByText(displaySafe(HOSTILE), { exact: false }).length).toBeGreaterThanOrEqual(3);
    expect(document.body.textContent).toContain("\\u{202E}");
    expect(document.body.textContent).not.toContain("\u202E");
  });
});

const MOCK_CASE_ID = "0123456789abcdef0123456789abcdef";
function caseSummaryId(): string {
  return MOCK_CASE_ID;
}
