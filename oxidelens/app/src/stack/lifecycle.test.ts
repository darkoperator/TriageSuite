// The Stack tab's run lifecycle as data: `step` is pure, so the orders of events a screen test can only sample are swept
// here. `Stack.test.tsx` proves the tab sends these events and draws these states.
import { describe, expect, it } from "vitest";
import type { Stack } from "../contract/generated/Stack";
import type { StackRow } from "../contract/generated/StackRow";
import { initialGridState } from "../grid/gridState";
import { drawnIsCurrent, drawnOf, IDLE, PAGE, runOf, step, type Command, type Life, type LifeEvent, type Request } from "./lifecycle";

const request = (column = "Channel"): Request => ({ state: initialGridState("evtxtriage_events"), by: [column], order: "rarest" });
const row = (value: string, i: number): StackRow => ({
  values: [value], kinds: ["text"], key: `${value}-${i}`, count: i + 1, hosts: 1, first: null, last: null, first_shown: null,
  last_shown: null, suspicious: 0, marks: { suspicious: 0, malicious: 0, malicious_flagged: 0, agent_malicious: 0 },
});
/** A page of `n` combinations whose values name `tag`, so two runs' rows never look alike. */
const page = (tag: string, n: number, truncated: boolean): Stack => ({
  by: ["Channel"], hosts_total: 2, distinct: truncated ? n + 5000 : n, rows_counted: 100, rows: Array.from({ length: n }, (_, i) => row(`${tag}-${i}`, i)),
  truncated, cells_clipped: false, time_semantics: "utc",
});

/** The state after `events`, and the commands the last of them gave. */
function after(events: LifeEvent[], from: Life = IDLE): { life: Life; commands: Command[] } {
  let s: { life: Life; commands: Command[] } = { life: from, commands: [] };
  for (const e of events) s = step(s.life, e);
  return s;
}

const startA: LifeEvent = { type: "start", id: "A", request: request(), zone: "UTC" };
const answerA: LifeEvent = { type: "page", id: "A", offset: 0, stack: page("A", 3, false) };
const summary = (id: string, zone = "UTC"): LifeEvent => ({ type: "summary", id, zone });
const changed: LifeEvent = { type: "case-changed" };
/** The first value of the drawn run's rows: whose rows are on screen. */
const drawnTag = (life: Life) => drawnOf(life)?.rows[0]?.values[0] ?? null;

describe("stack lifecycle", () => {
  it("asks_the_first_page_in_the_zone_it_started_in", () => {
    const s = after([startA]);
    expect(s.life.phase).toBe("running");
    expect(s.commands).toEqual([{ do: "page", run: "A", request: request(), zone: "UTC", offset: 0, limit: PAGE }]);
    const done = after([answerA], s.life);
    expect(done.life.phase).toBe("done");
    expect(drawnTag(done.life)).toBe("A-0");
    expect(drawnIsCurrent(done.life)).toBe(true);
  });

  it("show_more_reads_the_next_page_and_adds_it", () => {
    let s = after([startA, { type: "page", id: "A", offset: 0, stack: page("A", PAGE, true) }]);
    expect(s.life.phase).toBe("done");
    s = after([{ type: "more" }], s.life);
    expect(s.commands).toEqual([{ do: "page", run: "A", request: request(), zone: "UTC", offset: PAGE, limit: PAGE }]);
    // While the next page loads, the rows read so far stay drawn, and they are of the case as it is.
    expect(drawnOf(s.life)!.rows).toHaveLength(PAGE);
    expect(drawnIsCurrent(s.life)).toBe(true);
    s = after([{ type: "page", id: "A", offset: PAGE, stack: page("B", 2, false) }], s.life);
    expect(s.life.phase).toBe("done");
    expect(runOf(s.life)!.rows).toHaveLength(PAGE + 2);
    expect(runOf(s.life)!.account!.truncated).toBe(false);
    // Nothing more to read: Show more does nothing.
    expect(after([{ type: "more" }], s.life).commands).toEqual([]);
  });

  it("a_late_answer_of_another_run_or_offset_is_not_taken", () => {
    const s = after([startA, { type: "start", id: "B", request: request("EventId"), zone: "UTC" }]);
    expect(s.commands).toContainEqual({ do: "stop", run: "A" });
    // A's answer arrives late: nothing changes.
    expect(step(s.life, answerA).life).toBe(s.life);
    // A page of B at an offset B is not waiting for is dropped too.
    expect(step(s.life, { type: "page", id: "B", offset: PAGE, stack: page("B", 3, false) }).life).toBe(s.life);
    // A's refusal, late, changes nothing either.
    expect(step(s.life, { type: "refused", id: "A", reason: "boom" }).life).toBe(s.life);
  });

  it("case_changed_keeps_what_is_drawn_until_the_fresh_answer", () => {
    let s = after([startA, answerA, changed]);
    expect(s.life.phase).toBe("awaiting-summary");
    expect(drawnTag(s.life)).toBe("A-0");
    // The rows are from before the change: actions on them are off until the fresh answer.
    expect(drawnIsCurrent(s.life)).toBe(false);
    s = after([summary("A2")], s.life);
    expect(s.commands).toEqual([{ do: "page", run: "A2", request: request(), zone: "UTC", offset: 0, limit: PAGE }]);
    expect(drawnTag(s.life)).toBe("A-0");
    expect(drawnIsCurrent(s.life)).toBe(false);
    s = after([{ type: "page", id: "A2", offset: 0, stack: page("F", 3, false) }], s.life);
    expect(s.life.phase).toBe("done");
    expect(drawnTag(s.life)).toBe("F-0");
    expect(drawnIsCurrent(s.life)).toBe(true);
  });

  it("asked_again_it_reads_as_many_rows_as_were_drawn", () => {
    let s = after([startA, { type: "page", id: "A", offset: 0, stack: page("A", PAGE, true) }, { type: "more" }]);
    s = after([{ type: "page", id: "A", offset: PAGE, stack: page("A", PAGE, true) }, changed, summary("A2")], s.life);
    expect(s.commands).toEqual([{ do: "page", run: "A2", request: request(), zone: "UTC", offset: 0, limit: PAGE }]);
    s = after([{ type: "page", id: "A2", offset: 0, stack: page("F", PAGE, true) }], s.life);
    expect(s.commands).toEqual([{ do: "page", run: "A2", request: request(), zone: "UTC", offset: PAGE, limit: PAGE }]);
    // Until every page it had is read again, the old rows stay drawn.
    expect(drawnTag(s.life)).toBe("A-0");
    s = after([{ type: "page", id: "A2", offset: PAGE, stack: page("G", PAGE, true) }], s.life);
    expect(s.life.phase).toBe("done");
    expect(runOf(s.life)!.rows).toHaveLength(2 * PAGE);
    expect(drawnTag(s.life)).toBe("F-0");
  });

  it("a_change_while_running_stops_the_run_and_asks_again_on_the_summary", () => {
    let s = after([startA, answerA, changed, summary("A2"), changed]);
    expect(s.commands).toEqual([{ do: "stop", run: "A2" }]);
    expect(s.life.phase).toBe("awaiting-summary");
    expect(drawnTag(s.life)).toBe("A-0");
    // A2's answer, late, is not drawn.
    expect(step(s.life, { type: "page", id: "A2", offset: 0, stack: page("X", 3, false) }).life).toBe(s.life);
    s = after([summary("A3")], s.life);
    expect(s.commands).toEqual([{ do: "page", run: "A3", request: request(), zone: "UTC", offset: 0, limit: PAGE }]);
    expect(drawnTag(s.life)).toBe("A-0");
  });

  it("a_display_zone_change_asks_again_in_the_new_zone", () => {
    let s = after([startA, answerA]);
    // The same zone: nothing to do.
    expect(after([summary("S1")], s.life).commands).toEqual([]);
    s = after([changed, summary("A2", "America/New_York")], s.life);
    expect(s.commands).toEqual([{ do: "page", run: "A2", request: request(), zone: "America/New_York", offset: 0, limit: PAGE }]);
    // A run started before the summary that gives a new zone is asked again in it, even without a change event.
    s = after([startA, summary("B2", "Europe/Madrid")]);
    expect(s.commands).toEqual([
      { do: "stop", run: "A" },
      { do: "page", run: "B2", request: request(), zone: "Europe/Madrid", offset: 0, limit: PAGE },
    ]);
  });

  it("cancel_is_final", () => {
    // Cancel of a first answer: stopped, its call cancelled.
    let s = after([startA, { type: "cancel" }]);
    expect(s.commands).toEqual([{ do: "stop", run: "A" }]);
    expect(s.life.phase).toBe("stopped");
    // Nothing that arrives afterwards moves it: an answer, a change, a summary in another zone.
    for (const e of [answerA, changed, summary("Z", "Europe/Madrid"), { type: "more" } as LifeEvent]) {
      const next = step(s.life, e);
      expect(next.commands).toEqual([]);
      expect(next.life.phase).toBe("stopped");
    }
    // Cancel of a refresh: the rows from before the change stay drawn, not current, and nothing asks again.
    s = after([startA, answerA, changed, summary("A2"), { type: "cancel" }]);
    expect(s.commands).toEqual([{ do: "stop", run: "A2" }]);
    expect(drawnTag(s.life)).toBe("A-0");
    expect(drawnIsCurrent(s.life)).toBe(false);
    expect(after([summary("A3", "Europe/Madrid")], s.life).commands).toEqual([]);
    // Cancel while waiting for the summary: nothing runs, and the summary asks nothing.
    s = after([startA, answerA, changed, { type: "cancel" }]);
    expect(s.life.phase).toBe("stopped");
    expect(after([summary("A3")], s.life).commands).toEqual([]);
    expect(drawnIsCurrent(s.life)).toBe(false);
  });

  it("a_stopped_run_is_out_of_date_once_the_case_changes", () => {
    // Cancel during Show more: what was read stays, and is current until the case changes.
    let s = after([startA, { type: "page", id: "A", offset: 0, stack: page("A", PAGE, true) }, { type: "more" }, { type: "cancel" }]);
    expect(s.life.phase).toBe("stopped");
    expect(drawnIsCurrent(s.life)).toBe(true);
    s = after([changed], s.life);
    expect(s.life.phase).toBe("stopped");
    expect(drawnIsCurrent(s.life)).toBe(false);
  });

  it("a_refusal_in_words_is_drawn_and_a_stale_one_is_a_stop", () => {
    let s = after([startA, { type: "refused", id: "A", reason: "stack needs 1 to 4 columns (got 5)" }]);
    expect(s.life.phase).toBe("refused");
    expect(runOf(s.life)!.error).toBe("stack needs 1 to 4 columns (got 5)");
    // A change of the case asks a refused stack again (the column may have been declared since); its refusal stays drawn.
    s = after([changed, summary("A2")], s.life);
    expect(s.commands).toEqual([{ do: "page", run: "A2", request: request(), zone: "UTC", offset: 0, limit: PAGE }]);
    expect(drawnOf(s.life)!.error).toBe("stack needs 1 to 4 columns (got 5)");
    // Stopped without words (superseded, interrupted, no case): a stop, never an error.
    s = after([startA, { type: "refused", id: "A", reason: null }]);
    expect(s.life.phase).toBe("stopped");
    expect(runOf(s.life)!.error).toBeNull();
  });

  it("leave_stops_what_runs", () => {
    const s = after([startA, { type: "leave" }]);
    expect(s.life).toBe(IDLE);
    expect(s.commands).toEqual([{ do: "stop", run: "A" }]);
  });
});
