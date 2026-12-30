// The agent chip (ruling S11): hidden until an agent has made a request this session or something waits for review;
// `agent: <name> · working` while the app says an agent works (a request running, or one answered within 10 s), `idle`
// after; `· n to review` from the queue's counts; a click shows the Review tab. Its width at 1277 px is a model (jsdom
// lays nothing out): the CSS keeps the bar on one line, and the fixed items at their widest leave room for the rest.
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ActivityRow } from "../contract/generated/ActivityRow";
import type { BridgeStatus } from "../contract/generated/BridgeStatus";
import type { ReviewCounts } from "../contract/generated/ReviewCounts";
import { callsOf, emitEvent, failListen, overrideCommand } from "../test/backend";
import AgentChip, { CHIP_NAME_CHARS } from "./AgentChip";
import Shell from "./Shell";

vi.mock("../grid/measure", () => ({ measureText: vi.fn(() => 50) }));
vi.mock("../dialogs", () => ({ pickNewCasePath: vi.fn(), pickCaseFile: vi.fn(), pickRunFolder: vi.fn(), pickCsvFile: vi.fn() }));

beforeEach(() => {
  localStorage.clear();
  Object.defineProperty(HTMLElement.prototype, "offsetHeight", { configurable: true, get: () => 440 });
  Object.defineProperty(HTMLElement.prototype, "offsetWidth", { configurable: true, get: () => 1200 });
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const shellCss = readFileSync("src/shell/shell.css", "utf8");

const counts = (total: number): ReviewCounts => ({ entries: total, records: 0, batches: 0, proposals: 0, total });
const status = (agentWorking: string | null, lastAgent: string | null): BridgeStatus => ({
  serving: true, port: 49152, agent_working: agentWorking, last_agent: lastAgent,
});
const activity = (over: Partial<ActivityRow> = {}): ActivityRow => ({
  at: "2026-12-07T10:00:00.000000Z", at_shown: "2026-12-07 10:00:00", actor: "agent:claude", agent: true,
  command: "overview", args: "overview --case /cases/acme.case.duckdb", exit: 0, ms: 12, wrote: false, ...over,
});
const flush = () => act(async () => {
  await vi.advanceTimersByTimeAsync(0);
});

/** The chip by itself, for a case, with the Review-tab opener and the error sink as spies. */
function mountChip() {
  const onOpenReview = vi.fn();
  const onError = vi.fn();
  render(<AgentChip caseId="case-1" onOpenReview={onOpenReview} onError={onError} />);
  return { onOpenReview, onError };
}
/** The window's top bar, once the case is open. */
const topBar = () => waitFor(() => {
  const bar = document.querySelector<HTMLElement>("header.top-bar");
  if (bar === null) throw new Error("no top bar yet");
  return bar;
});
const chip = () => screen.queryByRole("button", { name: /agent:|to review/ });

describe("the agent chip", () => {
  it("the_chip_follows_s11", async () => {
    vi.useFakeTimers();
    // The app's own rule, as `activity.rs` keeps it: an agent works while its request runs, or for 10 s after it was
    // answered. The test stands in for the app with the fake clock; the chip itself only asks.
    let running = false;
    let answeredAt: number | null = null;
    const WORKING_FOR = 10_000;
    overrideCommand("bridge_status", () =>
      status(
        running || (answeredAt !== null && Date.now() - answeredAt < WORKING_FOR) ? "claude" : null,
        running || answeredAt !== null ? "claude" : null,
      ),
    );
    let waiting = 0;
    overrideCommand("review_counts", () => counts(waiting));
    const { onOpenReview, onError } = mountChip();
    await flush();

    // No agent this session and nothing waiting: no chip.
    expect(callsOf("bridge_status").length).toBeGreaterThan(0);
    expect(callsOf("review_counts")).toHaveLength(1);
    expect(chip()).toBeNull();

    // A request runs: the chip says so within one look at the app.
    running = true;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2_000);
    });
    expect(chip()).toHaveTextContent(/^agent: claude · working$/);

    // Answered: the activity event makes the chip ask again at once; still working for 10 s.
    running = false;
    answeredAt = Date.now();
    act(() => emitEvent("agent-activity", activity()));
    await flush();
    expect(chip()).toHaveTextContent(/^agent: claude · working$/);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(WORKING_FOR - 1);
    });
    expect(chip()).toHaveTextContent(/^agent: claude · working$/);
    // 10 s after the last request: idle, the agent still named.
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2_000);
    });
    expect(chip()).toHaveTextContent(/^agent: claude · idle$/);

    // Five items wait (a change that can move the queue re-reads its counts): `· 5 to review`.
    waiting = 5;
    act(() => emitEvent("case-changed", { kinds: ["review"], generation: 1 }));
    await flush();
    expect(chip()).toHaveTextContent(/^agent: claude · idle · 5 to review$/);
    // A change the queue does not follow reads nothing again.
    const read = callsOf("review_counts").length;
    act(() => emitEvent("case-changed", { kinds: ["notebook"], generation: 2 }));
    await flush();
    expect(callsOf("review_counts")).toHaveLength(read);
    // The same kinds the Review tab follows (ruling R10-1).
    for (const [n, kind] of ["entries", "records", "marks"].entries()) {
      act(() => emitEvent("case-changed", { kinds: [kind], generation: 3 + n }));
      await flush();
      expect(callsOf("review_counts")).toHaveLength(read + n + 1);
    }

    // A click opens the Review tab.
    fireEvent.click(chip()!);
    expect(onOpenReview).toHaveBeenCalledTimes(1);
    expect(onError).not.toHaveBeenCalled();
  });

  it("the_chip_shows_what_waits_with_no_agent", async () => {
    vi.useFakeTimers();
    overrideCommand("bridge_status", () => status(null, null));
    overrideCommand("review_counts", () => counts(1_234));
    mountChip();
    await flush();
    // An analyst's own queue (left from an earlier session): the count alone.
    expect(chip()).toHaveTextContent(/^1,234 to review$/);
    // The agent colour is the chip's: a class, never a colour from data.
    expect(chip()).toHaveClass("agent-chip");
  });

  it("only_the_newest_status_answer_counts", async () => {
    vi.useFakeTimers();
    overrideCommand("review_counts", () => counts(0));
    // The first question is held; the poll's second is answered; then the first fails, late.
    let failFirst!: (e: unknown) => void;
    const answers: (() => Promise<BridgeStatus>)[] = [
      () => new Promise<BridgeStatus>((_, reject) => (failFirst = reject)),
      () => Promise.resolve(status("claude", "claude")),
    ];
    overrideCommand("bridge_status", () => (answers.shift() ?? (() => Promise.resolve(status("claude", "claude"))))());
    const { onError } = mountChip();
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2_000);
    });
    expect(chip()).toHaveTextContent(/^agent: claude · working$/);
    await act(async () => {
      failFirst({ code: "internal", message: "an old question failed" });
      await vi.advanceTimersByTimeAsync(0);
    });
    // Its answer is older than what is shown: neither drawn nor reported.
    expect(onError).not.toHaveBeenCalled();
    expect(chip()).toHaveTextContent(/^agent: claude · working$/);

    // The newest question failing is reported.
    overrideCommand("bridge_status", () => Promise.reject({ code: "internal", message: "the newest failed" }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2_000);
    });
    expect(onError).toHaveBeenCalledWith({ code: "internal", message: "the newest failed" });
  });

  it.each(["superseded", "interrupted", "no_case"])("a_%s_answer_is_not_an_error", async (code) => {
    vi.useFakeTimers();
    overrideCommand("review_counts", () => counts(0));
    overrideCommand("bridge_status", () => status("claude", "claude"));
    const { onError } = mountChip();
    await flush();
    expect(chip()).toHaveTextContent(/^agent: claude · working$/);
    // The newest question ends with a late-answer outcome: never the analyst's error.
    overrideCommand("bridge_status", () => Promise.reject({ code, message: `the read ended: ${code}` }));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2_000);
    });
    expect(onError).not.toHaveBeenCalled();
    if (code === "no_case") {
      // No case: no bridge and nothing waiting, so no chip (ruling S11).
      expect(chip()).toBeNull();
    } else {
      // Stopped: the last answer stays up.
      expect(chip()).toHaveTextContent(/^agent: claude · working$/);
    }
  });

  it("a_failed_listen_is_reported", async () => {
    vi.useFakeTimers();
    failListen("agent-activity", { code: "internal", message: "the event bus is gone" });
    overrideCommand("bridge_status", () => status(null, "claude"));
    overrideCommand("review_counts", () => counts(0));
    const { onError } = mountChip();
    await flush();
    expect(onError).toHaveBeenCalledWith({ code: "internal", message: "the event bus is gone" });
    // The chip still follows the app by its poll.
    expect(chip()).toHaveTextContent(/^agent: claude · idle$/);
  });

  it("the_chip_opens_the_review_tab_in_the_shell", async () => {
    const user = userEvent.setup();
    render(<Shell />);
    await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
    await screen.findByRole("tab", { name: "Overview" });
    expect(screen.getByRole("tab", { name: "Overview" })).toHaveAttribute("aria-selected", "true");
    // The mock case's queue holds the five items of the engine's `agent_case` recording.
    const banner = await topBar();
    const theChip = await within(banner).findByRole("button", { name: /5 to review$/ });
    await user.click(theChip);
    await waitFor(() => expect(screen.getByRole("tab", { name: /^Review/ })).toHaveAttribute("aria-selected", "true"));
  });

  it("the_chip_fits_at_1277_px", async () => {
    // The longest the chip reads: an agent working, a 64-character name, and a five-digit queue.
    const name = "a".repeat(30) + "-" + "b".repeat(33);
    expect(name).toHaveLength(64);
    overrideCommand("bridge_status", () => status(name, name));
    overrideCommand("review_counts", () => counts(99_999));
    const user = userEvent.setup();
    render(<Shell />);
    await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
    const banner = await topBar();
    const theChip = await within(banner).findByRole("button", { name: /to review$/ });

    // The name is cut with an ellipsis; the whole of it is the tooltip.
    const shownName = theChip.querySelector(".agent-chip-name")!;
    expect(shownName.textContent).toBe(name.slice(0, CHIP_NAME_CHARS) + "…");
    expect(shownName).toHaveAttribute("title", name);
    expect(theChip).toHaveTextContent(`agent: ${name.slice(0, CHIP_NAME_CHARS)}… · working · 99,999 to review`);

    // The bar never wraps: one line, and the items that hold the case's own text (its name, what it holds, the analyst)
    // give way, cut with an ellipsis, while the chip and the buttons keep their size.
    const rule = (selector: string) => shellCss.match(new RegExp(`(^|\\n)${selector}\\s*\\{[^}]*\\}`))?.[0] ?? "";
    expect(rule("\\.top-bar")).toMatch(/white-space:\s*nowrap/);
    expect(rule("\\.top-bar")).not.toMatch(/flex-wrap:\s*wrap/);
    const shrinks = rule("\\.top-bar \\.case-name, \\.top-bar \\.case-counts, \\.top-bar \\.analyst");
    expect(shrinks).toMatch(/min-width:\s*0/);
    expect(shrinks).toMatch(/overflow:\s*hidden/);
    expect(shrinks).toMatch(/text-overflow:\s*ellipsis/);
    expect(rule("\\.top-bar > button")).toMatch(/flex:\s*none/);

    // The fixed items at their widest, by a model of the UI font (13 px Inter averages under 0.55 em a character; the
    // model takes 7.5 px), each button's padding and border, the gaps and the bar's padding: at 1277 px they leave room
    // for the case's own text.
    const CHAR_PX = 7.5;
    const px = (css: string, pattern: RegExp) => Number(css.match(pattern)?.[1]);
    const BUTTON_PX = 2 * (px(rule("\\.top-bar > button:not\\(\\.icon-button\\)"), /padding: \d+px (\d+)px/) + 1); // and a 1 px border
    const GAP_PX = px(rule("\\.top-bar"), /gap: (\d+)px/);
    const BAR_PADDING_PX = 24;
    const ROOM_LEFT_PX = 120;
    const bar = banner;
    const children = [...bar.children] as HTMLElement[];
    const flexible = (el: HTMLElement) => ["case-name", "case-counts", "analyst", "top-spacer"].some((c) => el.classList.contains(c));
    const fixed = children.filter((el) => !flexible(el));
    const width = (el: HTMLElement): number => {
      const text = [...(el.textContent ?? "")].length * CHAR_PX;
      const button = el.tagName === "BUTTON" ? el : el.querySelector("button");
      return text + (button !== null ? BUTTON_PX : 0);
    };
    const used = fixed.reduce((n, el) => n + width(el), 0) + (children.length - 1) * GAP_PX + BAR_PADDING_PX;
    expect(fixed).toContain(theChip);
    expect(used).toBeLessThanOrEqual(1277 - ROOM_LEFT_PX);
  });
});
