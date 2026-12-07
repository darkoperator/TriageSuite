// The activity panel (ruling S10) in the Review tab's side panel: what the bridge answered this session, read once and
// then streamed from `agent-activity`, newest at the bottom; each row's time as the app showed it (`at_shown`, on the
// display zone's clock), actor, command, exit and ms; the arguments as untrusted text cut at 300 characters with the
// whole as a tooltip; the agent colour on an agent's requests only.
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ActivityRow } from "../contract/generated/ActivityRow";
import Shell from "../shell/Shell";
import { callsOf, emitEvent, failListen, overrideCommand } from "../test/backend";

vi.mock("../grid/measure", () => ({ measureText: vi.fn(() => 50) }));
vi.mock("../dialogs", () => ({ pickNewCasePath: vi.fn(), pickCaseFile: vi.fn(), pickRunFolder: vi.fn(), pickCsvFile: vi.fn() }));

beforeEach(() => {
  localStorage.clear();
  Object.defineProperty(HTMLElement.prototype, "offsetHeight", { configurable: true, get: () => 440 });
  Object.defineProperty(HTMLElement.prototype, "offsetWidth", { configurable: true, get: () => 1200 });
});
afterEach(() => vi.restoreAllMocks());

const row = (n: number, over: Partial<ActivityRow> = {}): ActivityRow => ({
  at: `2026-12-07T10:00:0${n}.000000Z`,
  at_shown: `2026-12-07 05:00:0${n} -05:00`,
  actor: "agent:claude",
  agent: true,
  command: "find",
  args: `find 203.0.113.${n} --case /cases/acme.case.duckdb`,
  exit: 0,
  ms: 10 + n,
  wrote: false,
  ...over,
});

/** The shell with the recent case open and the Review tab shown. */
async function openReview() {
  const user = userEvent.setup();
  render(<Shell />);
  await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
  await screen.findByRole("tab", { name: "Overview" });
  await user.click(await screen.findByRole("tab", { name: /^Review/ }));
  return user;
}
const panel = () => screen.getByRole("region", { name: "Agent activity" });
const rows = () => within(panel()).queryAllByRole("listitem");

describe("the activity panel", () => {
  it("the_activity_panel_streams", async () => {
    overrideCommand("activity_list", () => [row(1)]);
    await openReview();
    // In the Review tab's side panel, read from the app's log when shown.
    const pane = screen.getByRole("complementary", { name: "Accept and edit" });
    expect(within(pane).getByRole("region", { name: "Agent activity" })).toBeInTheDocument();
    await waitFor(() => expect(rows()).toHaveLength(1));
    expect(callsOf("activity_list")[0].args).toEqual({ limit: 500 });

    // Each row: the time as shown on the display zone's clock (never `at`), the actor, the command, the exit and ms.
    const first = rows()[0];
    expect(first).toHaveTextContent("2026-12-07 05:00:01 -05:00");
    expect(first).not.toHaveTextContent("2026-12-07T10:00:01");
    expect(first).toHaveTextContent("agent:claude");
    expect(first).toHaveTextContent("find");
    expect(first).toHaveTextContent("exit 0");
    expect(first).toHaveTextContent("11 ms");
    expect(first).toHaveTextContent("find 203.0.113.1 --case /cases/acme.case.duckdb");

    // Rows arrive as the app announces them, newest at the bottom.
    act(() => emitEvent("agent-activity", row(2, { command: "mark set", exit: 4, wrote: false })));
    act(() => emitEvent("agent-activity", row(3, { command: "entry add", wrote: true })));
    await waitFor(() => expect(rows()).toHaveLength(3));
    expect(rows().map((r) => r.querySelector(".activity-command")?.textContent)).toEqual(["find", "mark set", "entry add"]);
    expect(rows()[1]).toHaveTextContent("exit 4");
    // Streamed: no re-read of the log for an announced row.
    expect(callsOf("activity_list")).toHaveLength(1);

    // Arguments are untrusted: drawn as text, made safe, cut at 300 characters with the whole as the tooltip.
    const hostile = `entry add --title "<img src=x onerror=alert(1)>" ‮evil ` + "x".repeat(400);
    act(() => emitEvent("agent-activity", row(4, { command: "entry add", args: hostile })));
    await waitFor(() => expect(rows()).toHaveLength(4));
    const args = rows()[3].querySelector(".activity-args") as HTMLElement;
    expect(panel().querySelector("img")).toBeNull();
    expect(args.textContent).toContain("<img src=x onerror=alert(1)>");
    expect(args.textContent).toContain("\\u{202E}");
    expect(args.textContent).not.toContain("‮");
    expect([...args.textContent!]).toHaveLength(301);
    expect(args.textContent!.endsWith("…")).toBe(true);
    expect(args.getAttribute("title")).toContain("x".repeat(400));
    expect(args.getAttribute("title")).not.toContain("‮");
  });

  it("analyst_requests_are_labelled_as_the_analysts", async () => {
    overrideCommand("activity_list", () => [
      row(1),
      row(2, { actor: "analyst:tester", agent: false, command: "overview", args: "overview --case /cases/acme.case.duckdb" }),
    ]);
    await openReview();
    await waitFor(() => expect(rows()).toHaveLength(2));
    const [agentRow, analystRow] = rows();
    // The agent's request carries the agent colour; the analyst's is labelled as the analyst's, with none.
    expect(agentRow.querySelector(".activity-actor")).toHaveClass("agent-words");
    expect(agentRow.querySelector(".activity-actor")).toHaveTextContent("agent:claude");
    expect(analystRow.querySelector(".activity-actor")).toHaveTextContent("analyst:tester");
    expect(analystRow.querySelector(".agent-words")).toBeNull();
    // An actor the request did not name is no agent's either.
    act(() => emitEvent("agent-activity", row(3, { actor: "unknown", agent: false, command: "usage" })));
    await waitFor(() => expect(rows()).toHaveLength(3));
    expect(rows()[2].querySelector(".agent-words")).toBeNull();
  });

  it("the_times_follow_the_display_zone", async () => {
    // The app renders `at_shown` on the zone current when it lists (ruling R12-1): the panel lists again when the zone moves.
    let shown = "2026-12-07 10:00:01";
    overrideCommand("activity_list", () => [row(1, { at_shown: shown })]);
    await openReview();
    await waitFor(() => expect(rows()[0]).toHaveTextContent("2026-12-07 10:00:01"));
    expect(callsOf("activity_list")).toHaveLength(1);
    // Another change lists nothing again.
    act(() => emitEvent("case-changed", { kinds: ["marks"], generation: 50 }));
    shown = "2026-12-07 05:00:01";
    act(() => emitEvent("case-changed", { kinds: ["display_zone"], generation: 51 }));
    await waitFor(() => expect(rows()[0]).toHaveTextContent("2026-12-07 05:00:01"));
    expect(callsOf("activity_list")).toHaveLength(2);
    // Still streaming after the re-read.
    act(() => emitEvent("agent-activity", row(2, { command: "mark set" })));
    await waitFor(() => expect(rows()).toHaveLength(2));
  });

  it("a_failed_listen_is_reported_and_the_log_still_read", async () => {
    failListen("agent-activity", { code: "internal", message: "the event bus is gone" });
    overrideCommand("activity_list", () => [row(1)]);
    await openReview();
    await waitFor(() => expect(rows()).toHaveLength(1));
    // The failure is the shell's error, in its words.
    await waitFor(() => expect(screen.getAllByText(/the event bus is gone/).length).toBeGreaterThan(0));
  });

  it("an_empty_session_says_so", async () => {
    await openReview();
    await waitFor(() => expect(within(panel()).getByText("No requests this session.")).toBeInTheDocument());
  });
});
