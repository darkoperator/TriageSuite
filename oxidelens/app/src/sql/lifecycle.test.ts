// The SQL run's lifecycle as data: `step` is pure, so the orders of events a screen test can only sample are swept here.
// `Sql.test.tsx` proves the tab sends these events and draws these states.
import { describe, expect, it } from "vitest";
import type { SqlResult } from "../contract/generated/SqlResult";
import { drawnIsCurrent, drawnOf, IDLE, runOf, step, type Command, type Life, type LifeEvent, type Request } from "./lifecycle";

const request = (limit = 100): Request => ({ sql: "SELECT _ox_row, Channel FROM evtxtriage_events", params: {}, limit });
/** A page of `n` rows whose first cell names `tag`, so two runs' rows never look alike. */
const page = (tag: string, n: number, truncated: boolean): SqlResult => ({
  columns: ["_ox_row", "Channel"],
  types: ["BIGINT", "VARCHAR"],
  time_semantics: [null, null],
  rows: Array.from({ length: n }, (_, i) => [`${i}`, `${tag}-${i}`]),
  truncated,
  cells_clipped: false,
  row_id_column: 0,
});

/** The state after `events`, and the commands the last of them gave. */
function after(events: LifeEvent[], from: Life = IDLE): { life: Life; commands: Command[] } {
  let s: { life: Life; commands: Command[] } = { life: from, commands: [] };
  for (const e of events) s = step(s.life, e);
  return s;
}

const startA: LifeEvent = { type: "start", id: "A", request: request() };
const answerA: LifeEvent = { type: "page", id: "A", offset: 0, result: page("A", 3, false), ms: 12 };
const changed = (id: string, shown = true): LifeEvent => ({ type: "case-changed", id, shown });
/** The first cell of the drawn run's rows' second column: whose rows are on screen. */
const drawnTag = (life: Life) => drawnOf(life)?.rows[0]?.[1] ?? null;

describe("sql lifecycle", () => {
  // Final review I2: the row actions and the CSV export act on the case as it is now, so they are on only while what is
  // drawn was read from it. Turns red if a held run, an out-of-date one or a stopped one the case changed under says it
  // is current, or if the fresh answer does not make it current again.
  it("what_is_drawn_is_current_only_while_it_was_read_from_the_case_as_it_is", () => {
    const at = (events: LifeEvent[]) => drawnIsCurrent(after(events).life);
    expect(at([])).toBe(false);
    expect(at([startA])).toBe(true);
    expect(at([startA, answerA])).toBe(true);
    // Shown: asked again at once, A held and drawn, from before the change.
    const refreshing = [startA, answerA, changed("A2")];
    expect(drawnTag(after(refreshing).life)).toBe("A-0");
    expect(at(refreshing)).toBe(false);
    expect(at([...refreshing, { type: "cancel" }])).toBe(false);
    expect(at([...refreshing, { type: "refused", id: "A2", reason: null }])).toBe(false);
    expect(at([...refreshing, { type: "page", id: "A2", offset: 0, result: page("A2", 2, false), ms: 3 }])).toBe(true);
    // Hidden: out of date until shown, and current once the fresh answer is drawn.
    const hidden = [startA, answerA, changed("A2", false)];
    expect(at(hidden)).toBe(false);
    expect(at([...hidden, { type: "shown", id: "A3" }])).toBe(false);
    expect(at([...hidden, { type: "shown", id: "A3" }, { type: "page", id: "A3", offset: 0, result: page("A3", 1, false), ms: 3 }])).toBe(true);
    expect(at([...hidden, { type: "cancel" }])).toBe(false);
    // Stopped by Cancel: the case's until the case changes after it, which asks nothing again.
    const stopped = [startA, { type: "page", id: "A", offset: 0, result: page("A", 50, true), ms: 3 }, { type: "cancel" }] satisfies LifeEvent[];
    expect(at(stopped)).toBe(true);
    expect(after([...stopped, changed("A2")]).commands).toEqual([]);
    expect(at([...stopped, changed("A2")])).toBe(false);
  });

  it("clear_stops_the_run_in_flight_and_draws_nothing", () => {
    // A query loaded in place: the run of the text it replaced is stopped, and none of its rows stay drawn.
    const running = after([startA]);
    expect(after([{ type: "clear" }], running.life)).toEqual({ life: IDLE, commands: [{ do: "stop", run: "A" }] });
    const done = after([startA, answerA]);
    expect(drawnTag(done.life)).toBe("A-0");
    expect(after([{ type: "clear" }], done.life)).toEqual({ life: IDLE, commands: [] });
    // A late page of the cleared run is not drawn.
    expect(after([{ type: "clear" }, answerA], running.life).life).toEqual(IDLE);
  });

  it("reads_pages_of_at_most_max_limit_until_the_limit", () => {
    const req = request(2500);
    let s = after([{ type: "start", id: "A", request: req }]);
    expect(s.commands).toEqual([{ do: "page", run: "A", request: req, offset: 0, limit: 1000 }]);
    s = after([{ type: "page", id: "A", offset: 0, result: page("A", 1000, true), ms: 5 }], s.life);
    expect(s.commands).toEqual([{ do: "page", run: "A", request: req, offset: 1000, limit: 1000 }]);
    s = after([{ type: "page", id: "A", offset: 1000, result: page("A", 1000, true), ms: 9 }], s.life);
    expect(s.commands).toEqual([{ do: "page", run: "A", request: req, offset: 2000, limit: 500 }]);
    s = after([{ type: "page", id: "A", offset: 2000, result: page("A", 500, true), ms: 14 }], s.life);
    // The limit is reached: done, and the engine's "more past this" is kept for the status.
    expect(s.life.phase).toBe("done");
    expect(s.commands).toEqual([]);
    expect(runOf(s.life)).toMatchObject({ pages: 3, truncated: true, ms: 14 });
    expect(runOf(s.life)!.rows).toHaveLength(2500);
  });

  it("a_page_of_another_run_or_offset_is_not_taken", () => {
    const s = after([startA, { type: "start", id: "B", request: request() }]);
    expect(s.commands).toContainEqual({ do: "stop", run: "A" });
    // A's answer arrives late: nothing changes.
    const late = step(s.life, answerA);
    expect(late.life).toBe(s.life);
    // A page of B at an offset B is not waiting for is dropped too.
    const wrong = step(s.life, { type: "page", id: "B", offset: 1000, result: page("B", 3, false), ms: 1 });
    expect(wrong.life).toBe(s.life);
  });

  it("case_changed_keeps_the_drawn_result_until_the_fresh_answer", () => {
    let s = after([startA, answerA, changed("A2")]);
    expect(s.life.phase).toBe("running");
    expect(s.commands).toEqual([{ do: "page", run: "A2", request: request(), offset: 0, limit: 100 }]);
    expect(drawnTag(s.life)).toBe("A-0");
    // A second change while the fresh run reads: it is stopped and asked again, and A still is what is drawn.
    s = after([changed("A3")], s.life);
    expect(s.commands).toEqual([{ do: "stop", run: "A2" }, { do: "page", run: "A3", request: request(), offset: 0, limit: 100 }]);
    expect(drawnTag(s.life)).toBe("A-0");
    s = after([{ type: "page", id: "A3", offset: 0, result: page("A3", 2, false), ms: 3 }], s.life);
    expect(s.life.phase).toBe("done");
    expect(drawnTag(s.life)).toBe("A3-0");
  });

  it("a_hidden_tab_asks_again_only_when_shown", () => {
    let s = after([startA, answerA, changed("X", false)]);
    expect(s.life.phase).toBe("outdated");
    expect(s.commands).toEqual([]);
    expect(drawnTag(s.life)).toBe("A-0");
    s = after([{ type: "shown", id: "A2" }], s.life);
    expect(s.commands).toEqual([{ do: "page", run: "A2", request: request(), offset: 0, limit: 100 }]);
    expect(drawnTag(s.life)).toBe("A-0");
    // Running while hidden: stopped, and asked again on return.
    s = after([startA, changed("Y", false)]);
    expect(s).toMatchObject({ life: { phase: "outdated" }, commands: [{ do: "stop", run: "A" }] });
  });

  it("cancel_is_final_and_keeps_what_is_drawn", () => {
    // A refresh stopped: A stays drawn, and nothing that arrives afterwards asks it again or draws the stopped run.
    const s = after([startA, answerA, changed("A2"), { type: "cancel" }]);
    expect(s.life.phase).toBe("stopped");
    expect(s.commands).toContainEqual({ do: "stop", run: "A2" });
    const late: LifeEvent[] = [
      changed("A3"), changed("A4", false), { type: "shown", id: "A5" },
      { type: "page", id: "A2", offset: 0, result: page("A2", 2, false), ms: 1 },
      { type: "refused", id: "A2", reason: null }, { type: "refused", id: "A2", reason: "Binder Error" },
    ];
    for (const e of late) {
      const next = step(s.life, e);
      // A change of the case only says the stopped rows are from before it (final review I2); nothing else moves.
      if (e.type === "case-changed") expect(next.life, e.type).toEqual({ ...s.life, stale: true });
      else expect(next.life, e.type).toBe(s.life);
      expect(next.commands, e.type).toEqual([]);
    }
    expect(drawnTag(s.life)).toBe("A-0");
    // Cancel of an outdated run: nothing runs, and showing the tab does not ask it again.
    const hidden = after([startA, answerA, changed("H", false), { type: "cancel" }, { type: "shown", id: "H2" }]);
    expect(hidden).toMatchObject({ life: { phase: "stopped" }, commands: [] });
  });

  it("a_refusal_is_asked_again_by_a_change_of_the_case_and_a_stale_one_is_a_stop", () => {
    const missing = "the query failed: Catalog Error: Table with name not_loaded_yet does not exist!";
    const refused = after([startA, { type: "refused", id: "A", reason: missing }]);
    expect(refused.life).toMatchObject({ phase: "refused", run: { error: missing } });
    // Nothing but a change of the case moves it: not a late page, not being shown, not Cancel.
    for (const e of [answerA, { type: "shown", id: "S" } as LifeEvent, { type: "cancel" } as LifeEvent]) {
      expect(step(refused.life, e).life, e.type).toBe(refused.life);
    }
    // A load may bring the relation: the query is asked again, its refusal drawn until the fresh answer.
    const again = after([changed("A2")], refused.life);
    expect(again.commands).toEqual([{ do: "page", run: "A2", request: request(), offset: 0, limit: 100 }]);
    expect(drawnOf(again.life)?.error).toBe(missing);
    const loaded = after([{ type: "page", id: "A2", offset: 0, result: page("A2", 2, false), ms: 4 }], again.life);
    expect(loaded.life.phase).toBe("done");
    expect(drawnOf(loaded.life)).toMatchObject({ error: null });
    expect(drawnTag(loaded.life)).toBe("A2-0");
    // Hidden: out of date, asked again once shown.
    const hidden = after([changed("H", false)], refused.life);
    expect(hidden).toMatchObject({ life: { phase: "outdated" }, commands: [] });
    expect(after([{ type: "shown", id: "H2" }], hidden.life).commands).toEqual([{ do: "page", run: "H2", request: request(), offset: 0, limit: 100 }]);
    // A refusal Cancel stopped is not: a stopped run stays stopped.
    const stopped = after([startA, { type: "cancel" }, { type: "refused", id: "A", reason: missing }, changed("C")]);
    expect(stopped).toMatchObject({ life: { phase: "stopped" }, commands: [] });
    const stale = after([startA, { type: "refused", id: "A", reason: null }]);
    expect(stale.life).toMatchObject({ phase: "stopped", run: { error: null } });
  });

  it("an_empty_page_ends_the_run", () => {
    const s = after([startA, { type: "page", id: "A", offset: 0, result: page("A", 0, true), ms: 1 }]);
    expect(s).toMatchObject({ life: { phase: "done" }, commands: [] });
  });

  it("leave_stops_what_runs", () => {
    expect(after([startA, { type: "leave" }])).toEqual({ life: IDLE, commands: [{ do: "stop", run: "A" }] });
  });
});
