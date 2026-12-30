// The Processing tab (step 6): captures added by picker or drop and validated on add, the queue run one item at a
// time, per-host and per-tool progress, the log, cancel and retry into a fresh folder, a partial run's *Retry failed
// tools*, preflight findings, the re-processing note, and the shell's confirmations before quitting or closing the case
// while the queue works (ruling P13). Against the mock backend's scripted queue (`mock/processing.ts`) through the real
// `api.ts`, in the whole shell; the queue moves only when a test steps it (`advanceMockProcessing`).
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as dialogs from "../dialogs";
import { advanceMockProcessing, appendMockProcessingLog, mockCall, mockEmit, setMockFoundBinary } from "../mock/backend";
import type { QueueView } from "../contract/generated/QueueView";
import type { Settings } from "../contract/generated/Settings";
import type { SettingsReply } from "../contract/generated/SettingsReply";
import Shell from "../shell/Shell";
import { callLog, callsOf, overrideCommand } from "../test/backend";
import Progress, { formatDuration } from "./Progress";

vi.mock("../grid/measure", () => ({ measureText: vi.fn(() => 50) }));
vi.mock("../dialogs", async (original) => ({
  ...(await original<typeof import("../dialogs")>()),
  pickCaptureFolders: vi.fn(),
  pickCaptureZips: vi.fn(),
  pickOutputFolder: vi.fn(),
}));

const RANGE_COPY = "filters event logs, IIS logs and the USN journal only; overrides the TOML's timeline bounds";
const NOTE_COPY = "already in this case; processing again creates a new generation";

beforeEach(async () => {
  localStorage.clear();
  Object.defineProperty(HTMLElement.prototype, "offsetHeight", { configurable: true, get: () => 440 });
  Object.defineProperty(HTMLElement.prototype, "offsetWidth", { configurable: true, get: () => 1200 });
  // A TriageSuite binary is configured: the backend refuses to add a capture without one.
  const { settings } = await mockCall<SettingsReply>("settings_get");
  await mockCall("settings_update", { settings: { ...settings, processing: { ...settings.processing, binary: "/opt/TriageSuite" } } satisfies Settings });
});
afterEach(() => vi.restoreAllMocks());

// ---- helpers ------------------------------------------------------------------------------------------------------------
const panel = () => screen.getByRole("tabpanel", { name: /^Processing/ });
const queueList = () => within(panel()).getByRole("list", { name: "Processing queue" });
const itemButtons = () => within(queueList()).queryAllByRole("button");
const itemNamed = (name: string) => itemButtons().find((b) => b.getAttribute("data-name") === name)!;
/** Each item's state, by its name, in the order drawn. */
const states = () => itemButtons().map((b) => `${b.getAttribute("data-name")}:${b.getAttribute("data-state")}`);
const detail = () => within(panel()).getByRole("region", { name: "Selected capture" });
const step = (n = 1) => act(() => advanceMockProcessing(n));
const settle = (ms = 30) => act(() => new Promise((r) => setTimeout(r, ms)));

async function openProcessing() {
  const user = userEvent.setup();
  render(<Shell />);
  await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
  await screen.findByRole("tab", { name: "Overview" });
  await user.click(await screen.findByRole("tab", { name: /^Processing/ }));
  await within(panel()).findByRole("list", { name: "Processing queue" });
  return user;
}

async function chooseOutput(user: ReturnType<typeof userEvent.setup>, parent = "/out") {
  vi.mocked(dialogs.pickOutputFolder).mockResolvedValueOnce(parent);
  await user.click(within(panel()).getByRole("button", { name: "Choose output folder…" }));
  await within(panel()).findByText(parent);
}

async function addZips(user: ReturnType<typeof userEvent.setup>, paths: string[]) {
  vi.mocked(dialogs.pickCaptureZips).mockResolvedValueOnce(paths);
  await user.click(within(panel()).getByRole("button", { name: "Add .zip…" }));
  const names = paths.map((p) => p.split("/").pop()!);
  await waitFor(() => expect(itemButtons().map((b) => b.getAttribute("data-name"))).toEqual(expect.arrayContaining(names)));
}

/** Adds the captures, validates them, chooses the output folder and runs the queue. */
async function runQueue(user: ReturnType<typeof userEvent.setup>, paths: string[]) {
  await addZips(user, paths);
  await step(); // validated
  await chooseOutput(user);
  await user.click(within(panel()).getByRole("button", { name: "Run queue" }));
  await waitFor(() => expect(callsOf("processing_run_queue")).toHaveLength(1));
}

async function select(user: ReturnType<typeof userEvent.setup>, name: string) {
  await user.click(itemNamed(name));
  await waitFor(() => expect(itemNamed(name)).toHaveAttribute("aria-current", "true"));
}

/** A promise a test settles by hand: holds a backend answer back. */
function held<T>() {
  let release!: (v: T) => void;
  const promise = new Promise<T>((r) => (release = r));
  return { promise, release };
}

describe("the Processing tab", () => {
  it("add_folder_and_zip_validate_on_add", async () => {
    const user = await openProcessing();
    vi.mocked(dialogs.pickCaptureFolders).mockResolvedValueOnce(["/captures/WS02"]);
    await user.click(within(panel()).getByRole("button", { name: "Add folder…" }));
    await addZips(user, ["/captures/invalid-empty.zip"]);
    expect(callsOf("processing_add").map((c) => c.args)).toEqual([{ paths: ["/captures/WS02"] }, { paths: ["/captures/invalid-empty.zip"] }]);
    await waitFor(() => expect(states()).toEqual(["WS02:validating", "invalid-empty.zip:validating"]));
    await chooseOutput(user);
    // Nothing is queued while both are being validated: Run queue waits on them, so it is on.
    expect(within(panel()).getByRole("button", { name: "Run queue" })).toBeEnabled();

    await step();
    await waitFor(() => expect(states()).toEqual(["WS02:queued", "invalid-empty.zip:invalid"]));
    await select(user, "invalid-empty.zip");
    expect(within(detail()).getByText(/no collection run would process/)).toBeInTheDocument();
    expect(within(panel()).getByRole("button", { name: "Run queue" })).toBeEnabled();

    // With only the invalid item left there is nothing to run.
    await select(user, "WS02");
    await user.click(within(detail()).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(states()).toEqual(["invalid-empty.zip:invalid"]));
    expect(within(panel()).getByRole("button", { name: "Run queue" })).toBeDisabled();
  });

  it("a_dropped_path_is_added", async () => {
    const user = await openProcessing();
    await act(async () => mockEmit("tauri://drag-drop" as never, { paths: ["/captures/WS02.zip"], position: { x: 1, y: 1 } } as never));
    await waitFor(() => expect(states()).toEqual(["WS02.zip:validating"]));
    expect(callsOf("processing_add").map((c) => c.args)).toEqual([{ paths: ["/captures/WS02.zip"] }]);

    // A drop while another tab is shown is not the Processing tab's.
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    await act(async () => mockEmit("tauri://drag-drop" as never, { paths: ["/captures/WS03.zip"], position: { x: 1, y: 1 } } as never));
    await settle();
    expect(callsOf("processing_add")).toHaveLength(1);
  });

  it("run_queue_runs_items_in_order_one_at_a_time", async () => {
    const user = await openProcessing();
    await runQueue(user, ["/captures/WS02.zip", "/captures/WS03.zip"]);
    const busy = new Set(["preflight", "running", "importing"]);
    const seen: string[][] = [];
    for (let i = 0; i < 14; i++) {
      await step();
      await settle(5);
      const now = states();
      seen.push(now);
      expect(now.filter((s) => busy.has(s.split(":")[1])).length).toBeLessThanOrEqual(1);
    }
    // The first item is done before the second leaves the queue.
    const secondStarted = seen.findIndex((s) => s[1] !== "WS03.zip:queued");
    expect(seen[secondStarted - 1][0]).toBe("WS02.zip:done");
    expect(seen[secondStarted][0]).toBe("WS02.zip:done");
    await waitFor(() => expect(states()).toEqual(["WS02.zip:done", "WS03.zip:done"]));
    expect(within(panel()).queryByText("Processing…")).toBeNull();
  });

  it("progress_and_log_come_before_the_options_while_running", async () => {
    const user = await openProcessing();
    await runQueue(user, ["/captures/WS02.zip"]);
    await step(3); // preflight, running, evtx done
    await waitFor(() => expect(states()).toEqual(["WS02.zip:running"]));
    await select(user, "WS02.zip");
    const before = (a: Element, b: Element) => (a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0;
    const progress = () => within(detail()).getByRole("region", { name: "Progress" });
    const form = () => within(detail()).getByRole("form", { name: "Run options" });
    expect(before(progress(), form())).toBe(true);
    // Once it has ended, the options come first again.
    await step(8);
    await waitFor(() => expect(states()).toEqual(["WS02.zip:done"]));
    expect(before(form(), progress())).toBe(true);
  });

  it("a_multi_line_tool_message_is_one_line", () => {
    // An external tool's stderr arrives with line breaks: one line in the cell, not `\u{000A}` escapes.
    render(
      <Progress
        progress={{
          archives: [], exit_code: null, manifest: null,
          hosts: [{
            output_id: "WS02", host: "WS02", capture_type: "kape", status: "running", run_dir: null,
            tools: [{ tool: "takajo", status: "failed", duration_ms: 5, rows: null, message: "exit 1:\r\n  The handle is invalid\n" }],
          }],
        }}
      />,
    );
    const row = screen.getByRole("row", { name: /^takajo / });
    expect(within(row).getByText("exit 1: The handle is invalid")).toBeInTheDocument();
    expect(row.textContent).not.toContain("\\u{");
  });

  it("progress_shows_hosts_and_tools_with_durations", async () => {
    expect([0, 999, 1000, 1234, 59_999, 65_000, 3_600_000, 3_725_000].map(formatDuration)).toEqual([
      "0 ms", "999 ms", "1.0 s", "1.2 s", "59.9 s", "1 min 5 s", "1 h 0 min", "1 h 2 min",
    ]);
    const user = await openProcessing();
    // The mock's `twice` capture collects one machine twice: two hosts named alike, told apart by their output ids.
    await runQueue(user, ["/captures/WS02-twice.zip"]);
    await step(4); // preflight, running, evtx done, srum done
    const progress = within(detail()).getByRole("region", { name: "Progress" });
    await waitFor(() => expect(within(progress).getAllByRole("table", { name: /^Host WS02/ })).toHaveLength(2));
    const first = within(progress).getAllByRole("table", { name: /^Host WS02/ })[0];
    const row = (tool: string) => within(first).getByRole("row", { name: new RegExp(`^${tool} `) });
    expect(within(row("evtx")).getByText("1.2 s")).toBeInTheDocument();
    expect(within(row("evtx")).getByText("4210")).toBeInTheDocument();
    expect(within(row("srum")).getByText("850 ms")).toBeInTheDocument();
    expect(within(row("hayabusa")).getByText("running")).toBeInTheDocument();
    await step();
    await waitFor(() => expect(within(row("hayabusa")).getByText("1 min 5 s")).toBeInTheDocument());
  });

  it("time_range_label_is_exact", async () => {
    const user = await openProcessing();
    await addZips(user, ["/captures/WS02.zip"]);
    await step();
    const hint = within(detail()).getByText(RANGE_COPY);
    expect(hint.textContent).toBe(RANGE_COPY);
    const start = within(detail()).getByRole("textbox", { name: /^Start/ });
    expect(start).toHaveAttribute("aria-describedby", hint.id);
    expect(within(detail()).getByRole("textbox", { name: /^End/ })).toHaveAttribute("aria-describedby", hint.id);
    // The times go to the backend as typed, on the display zone's clock: Rust converts them.
    await user.type(start, "2026-01-02 03:04:05");
    await user.click(within(detail()).getByRole("button", { name: "Save options" }));
    await waitFor(() => expect(callsOf("processing_set_options")).toHaveLength(1));
    const args = callsOf("processing_set_options")[0].args as { options: { start: string | null; end: string | null } };
    expect(args.options.start).toBe("2026-01-02 03:04:05");
    expect(args.options.end).toBeNull();
  });

  it("unsaved_options_hold_run_queue", async () => {
    // Typed options a run would not use: Run queue waits until they are saved or discarded, rather than ignoring them.
    const user = await openProcessing();
    await addZips(user, ["/captures/WS02.zip"]);
    await step();
    await chooseOutput(user);
    const run = () => within(panel()).getByRole("button", { name: "Run queue" });
    expect(run()).toBeEnabled();
    const start = within(detail()).getByRole("textbox", { name: /^Start/ });
    await user.type(start, "2026-01-02 03:04:05");
    expect(run()).toBeDisabled();
    expect(within(panel()).getByText("Save or discard the item's options first")).toBeInTheDocument();
    await user.click(within(detail()).getByRole("button", { name: "Discard changes" }));
    expect(start).toHaveValue("");
    expect(run()).toBeEnabled();

    await user.type(start, "2026-01-02 03:04:05");
    expect(run()).toBeDisabled();
    await user.click(within(detail()).getByRole("button", { name: "Save options" }));
    await waitFor(() => expect(run()).toBeEnabled());
    expect(start).toHaveValue("2026-01-02 03:04:05");
    expect(within(detail()).queryByText(/^Unsaved options/)).toBeNull();
  });

  it("cancel_then_retry_uses_a_new_folder", async () => {
    const user = await openProcessing();
    await runQueue(user, ["/captures/WS02.zip"]);
    await step(2); // preflight, running
    await waitFor(() => expect(states()).toEqual(["WS02.zip:running"]));
    const folder = () => within(detail()).getByLabelText("Output folder of this run").textContent;
    const first = folder();
    expect(first).toMatch(/^\/out\/WS02-/);
    await user.click(within(detail()).getByRole("button", { name: "Cancel" }));
    await waitFor(() => expect(callsOf("processing_cancel").map((c) => c.args)).toEqual([{ id: 1 }]));
    await step();
    await waitFor(() => expect(states()).toEqual(["WS02.zip:cancelled"]));
    expect(within(detail()).getByText(/nothing was loaded/i)).toBeInTheDocument();

    await user.click(within(detail()).getByRole("button", { name: "Retry" }));
    await waitFor(() => expect(callsOf("processing_retry").map((c) => c.args)).toEqual([{ id: 1, failedOnly: false }]));
    await waitFor(() => expect(states()).toEqual(["WS02.zip:queued"]));
    await step(2); // preflight, then running in the folder preflight made
    await waitFor(() => expect(states()).toEqual(["WS02.zip:running"]));
    await waitFor(() => expect(folder()).toMatch(/^\/out\/WS02-/));
    expect(folder()).not.toBe(first);
  });

  it("partial_offers_retry_failed_tools", async () => {
    const user = await openProcessing();
    await runQueue(user, ["/captures/WS02-partial.zip", "/captures/WS03.zip"]);
    await step(14);
    await waitFor(() => expect(states()).toEqual(["WS02-partial.zip:partial", "WS03.zip:done"]));
    // A done item offers no retry.
    await select(user, "WS03.zip");
    expect(within(detail()).queryByRole("button", { name: /^Retry/ })).toBeNull();

    await select(user, "WS02-partial.zip");
    expect(within(detail()).getByText(/these tools failed: srum/)).toBeInTheDocument();
    expect(itemNamed("WS02-partial.zip")).toHaveTextContent("Partial");
    await user.click(within(detail()).getByRole("button", { name: "Retry failed tools" }));
    await waitFor(() => expect(callsOf("processing_retry").map((c) => c.args)).toEqual([{ id: 1, failedOnly: true }]));
    await waitFor(() => expect(states()[0]).toBe("WS02-partial.zip:queued"));
  });

  it("partial_for_damaged_files_names_no_tool", async () => {
    // The suite exits 5 with every tool ok when event logs lost data: retrying a tool would read no more.
    const user = await openProcessing();
    await runQueue(user, ["/captures/WS02-damaged.zip"]);
    await step(8);
    await waitFor(() => expect(states()).toEqual(["WS02-damaged.zip:partial"]));
    expect(itemNamed("WS02-damaged.zip")).toHaveTextContent("Partial · damaged files");
    await select(user, "WS02-damaged.zip");
    expect(within(detail()).getByText(/partial: damaged files were read only in part/)).toBeInTheDocument();
    expect(within(detail()).queryByRole("button", { name: "Retry failed tools" })).toBeNull();
    expect(within(detail()).getByRole("button", { name: "Retry" })).toBeEnabled();
  });

  it("done_names_a_failed_external_tool", async () => {
    // Hayabusa fails but the run exits 0 (an external tool never changes the exit code): the item is Done, and says so.
    const user = await openProcessing();
    await runQueue(user, ["/captures/WS02-hayabusa.zip"]);
    await step(8);
    await waitFor(() => expect(states()).toEqual(["WS02-hayabusa.zip:done"]));
    expect(itemNamed("WS02-hayabusa.zip")).toHaveTextContent("Done · hayabusa failed");
    await select(user, "WS02-hayabusa.zip");
    expect(within(detail()).getByText("Loaded into the case; these tools failed: hayabusa.")).toBeInTheDocument();
    const warnings = within(detail()).getByRole("list", { name: "Warnings" });
    expect(within(warnings).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "these tools failed: hayabusa (see their rows; the run still exited 0)",
    ]);
  });

  it("blocked_shows_findings", async () => {
    const user = await openProcessing();
    await runQueue(user, ["/captures/WS02-blocked.zip"]);
    await step(2);
    await waitFor(() => expect(states()).toEqual(["WS02-blocked.zip:blocked"]));
    const findings = within(detail()).getByRole("list", { name: "Preflight findings" });
    expect(within(findings).getAllByRole("listitem").map((li) => li.textContent)).toEqual([
      "the config has no profile quick",
      "hayabusa: the rules folder is not there",
    ]);
    expect(within(detail()).getByRole("button", { name: "Retry" })).toBeEnabled();
    expect(within(detail()).queryByRole("button", { name: "Retry failed tools" })).toBeNull();
  });

  it("log_tail_updates_while_running", async () => {
    const user = await openProcessing();
    await runQueue(user, ["/captures/WS02.zip"]);
    await step(2);
    await waitFor(() => expect(states()).toEqual(["WS02.zip:running"]));
    const log = () => within(detail()).getByRole("textbox", { name: "Run log" }) as HTMLTextAreaElement;
    await waitFor(() => expect(log().value).toContain("run started"));
    // A line the run writes, with no queue event: the tab polls the tail while the item runs. Its bidi control is
    // shown escaped.
    act(() => appendMockProcessingLog(1, "evtx: parsed ‮exe.txt\n"));
    await waitFor(() => expect(log().value).toContain("evtx: parsed \\u{202E}exe.txt"), { timeout: 3000 });

    await step(4);
    await waitFor(() => expect(states()).toEqual(["WS02.zip:done"]));
    await settle(50);
    const reads = callsOf("processing_log_tail").length;
    act(() => appendMockProcessingLog(1, "after the end\n"));
    await settle(1600);
    expect(callsOf("processing_log_tail")).toHaveLength(reads);
    expect(log().value).not.toContain("after the end");
  });

  it("quitting_during_a_run_asks_first", async () => {
    await openProcessing();
    const user = userEvent.setup();
    act(() => mockEmit("processing-quit-requested", { reason: "quit" }));
    let dialog = await screen.findByRole("alertdialog", { name: "Quit OxideLens?" });
    expect(dialog).toHaveTextContent("Processing is in progress; quitting cancels it");
    await user.click(within(dialog).getByRole("button", { name: "Keep running" }));
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(callsOf("processing_quit_confirmed")).toHaveLength(0);

    // Confirmed: the quit can take a while (an import under way), so the dialog says so and takes no more clicks.
    const answer = held<null>();
    overrideCommand("processing_quit_confirmed", () => answer.promise);
    act(() => mockEmit("processing-quit-requested", { reason: "quit" }));
    dialog = await screen.findByRole("alertdialog", { name: "Quit OxideLens?" });
    await user.click(within(dialog).getByRole("button", { name: "Quit" }));
    expect(callsOf("processing_quit_confirmed")).toHaveLength(1);
    await waitFor(() => expect(dialog).toHaveTextContent("Quitting…"));
    for (const b of within(dialog).getAllByRole("button")) expect(b).toBeDisabled();
    await act(async () => answer.release(null));
    expect(screen.getByRole("alertdialog", { name: "Quit OxideLens?" })).toHaveTextContent("Quitting…");
  });

  it("already_in_case_note_shows", async () => {
    const user = await openProcessing();
    await addZips(user, ["/captures/WS01.zip", "/captures/WS02.zip"]);
    await step();
    await select(user, "WS01.zip");
    expect(within(detail()).getByText(`WS01: ${NOTE_COPY}`)).toBeInTheDocument();
    await select(user, "WS02.zip");
    expect(within(detail()).queryByText(new RegExp(NOTE_COPY))).toBeNull();
  });

  it("closing_the_case_while_processing_asks_first", async () => {
    const user = await openProcessing();
    await runQueue(user, ["/captures/WS02.zip"]);
    await step(2);
    await waitFor(() => expect(states()).toEqual(["WS02.zip:running"]));

    await user.click(screen.getByRole("button", { name: "Close case" }));
    let dialog = await screen.findByRole("alertdialog", { name: "Close the case?" });
    expect(dialog).toHaveTextContent("Processing is in progress");
    await user.click(within(dialog).getByRole("button", { name: "Keep open" }));
    expect(callsOf("case_close")).toHaveLength(0);
    expect(callsOf("processing_cancel")).toHaveLength(0);
    expect(screen.getByRole("tab", { name: /^Processing/ })).toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: "Close case" }));
    dialog = await screen.findByRole("alertdialog", { name: "Close the case?" });
    await user.click(within(dialog).getByRole("button", { name: "Close case" }));
    await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ });
    expect(callsOf("processing_cancel").map((c) => c.args)).toEqual([{ id: 1 }]);
    const at = (cmd: string) => callLog.findIndex((c) => c.cmd === cmd);
    expect(at("processing_cancel")).toBeLessThan(at("case_close"));
  });

  it("closing_the_case_asks_when_the_queue_cannot_be_read", async () => {
    const user = await openProcessing();
    overrideCommand("processing_state", () => Promise.reject({ code: "io", message: "the queue could not be read" }));
    await user.click(screen.getByRole("button", { name: "Close case" }));
    const dialog = await screen.findByRole("alertdialog", { name: "Close the case?" });
    expect(screen.getByRole("alert")).toHaveTextContent("the queue could not be read");
    expect(callsOf("case_close")).toHaveLength(0);
    await user.click(within(dialog).getByRole("button", { name: "Close case" }));
    await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ });
    expect(callsOf("case_close")).toHaveLength(1);
  });

  it("closing_the_case_twice_sends_one_close", async () => {
    const user = await openProcessing();
    const answer = held<null>();
    overrideCommand("case_close", () => answer.promise.then(() => mockCall("case_close", {})));
    const close = screen.getByRole("button", { name: "Close case" });
    await user.click(close);
    await user.click(close);
    await settle();
    expect(callsOf("case_close")).toHaveLength(1);
    await act(async () => answer.release(null));
    await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ });
    expect(callsOf("case_close")).toHaveLength(1);
  });

  it("a_failed_run_message_ends_in_one_period", async () => {
    const user = await openProcessing();
    await runQueue(user, ["/captures/WS02-fail.zip"]);
    await step(5);
    await waitFor(() => expect(states()).toEqual(["WS02-fail.zip:failed"]));
    // The suite's exit message has no stop of its own: one is added.
    expect(within(detail()).getByText(/^TriageSuite exited 6: every/).textContent).toBe(
      "TriageSuite exited 6: every artifact failed. Nothing was loaded; the output stays on disk.",
    );
    // A message that already ends in a period (an import refusal, say) gets no second one.
    overrideCommand("processing_state", async () => {
      const q = await mockCall<QueueView>("processing_state", {});
      return { ...q, items: q.items.map((i) => ({ ...i, state: { kind: "failed", exit_code: null, message: "the run could not be added: disk full." } })) };
    });
    act(() => mockEmit("processing-changed", { seq: 999 }));
    const line = await within(detail()).findByText(/^the run could not be added/);
    expect(line.textContent).toBe("the run could not be added: disk full. Nothing was loaded; the output stays on disk.");
  });

  it("closing_the_case_with_the_queue_idle_does_not_ask", async () => {
    const user = await openProcessing();
    await addZips(user, ["/captures/WS02.zip"]);
    await step();
    await user.click(screen.getByRole("button", { name: "Close case" }));
    await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ });
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(callsOf("processing_cancel")).toHaveLength(0);
  });
});

describe("the Processing tab with no saved binary", () => {
  const CHOOSE = /Choose the TriageSuite binary in Settings before adding a capture/;
  beforeEach(async () => {
    const { settings } = await mockCall<SettingsReply>("settings_get");
    await mockCall("settings_update", { settings: { ...settings, processing: { ...settings.processing, binary: null } } satisfies Settings });
  });

  it("an_installed_one_is_used_without_being_asked_for", async () => {
    setMockFoundBinary({ path: "/opt/installed/TriageSuite", version: "0.4.0", source: "path" });
    const user = await openProcessing();
    await waitFor(() => expect(callsOf("processing_found_binary")).not.toHaveLength(0));
    await settle();
    expect(within(panel()).queryByText(CHOOSE)).toBeNull();
    await runQueue(user, ["/captures/WS02.zip"]);
  });

  it("a_lookup_that_fails_is_not_answered_with_choose_a_binary", async () => {
    overrideCommand("processing_found_binary", () => {
      throw { code: "internal", message: "no answer" };
    });
    const user = await openProcessing();
    expect(await within(panel()).findByText(/Could not look for an installed TriageSuite: no answer/)).toBeInTheDocument();
    expect(within(panel()).queryByText(CHOOSE)).toBeNull();
    overrideCommand("processing_found_binary", () => ({ path: "/opt/installed/TriageSuite", version: "0.4.0", source: "path" }));
    await user.click(within(panel()).getByRole("button", { name: "Look again" }));
    await waitFor(() => expect(within(panel()).queryByText(/Could not look/)).toBeNull());
    expect(within(panel()).queryByText(CHOOSE)).toBeNull();
    expect(within(panel()).getByText(/Choose an output folder/)).toBeInTheDocument();
  });

  it("with_none_installed_it_is_asked_for", async () => {
    await openProcessing();
    expect(await within(panel()).findByText(CHOOSE)).toBeInTheDocument();
    expect(within(panel()).getByRole("button", { name: "Run queue" })).toBeDisabled();
  });
});
