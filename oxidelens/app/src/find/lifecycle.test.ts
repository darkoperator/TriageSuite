// The Find lifecycle as data: `step` is pure, so the orders of events a screen test can only sample are swept here.
// `Find.test.tsx` proves the screen sends these events and draws these states.
import { describe, expect, it } from "vitest";
import type { FindCommon } from "../contract/generated/FindCommon";
import type { FindHit } from "../contract/generated/FindHit";
import type { FindResult } from "../contract/generated/FindResult";
import { drawnIsCurrent, drawnOf, IDLE, runOf, step, type Command, type Inputs, type Life, type LifeEvent } from "./lifecycle";

const plain: Inputs = { value: "203.0.113.7", mode: "exact", hosts: [], from: "", to: "" };
const ranged: Inputs = { ...plain, from: "2026-01-05 02:15:00", to: "2026-01-05 02:16:00" };
const hit = (relation: string): FindHit => ({
  relation, column: "RemoteHost", host: "WS01", count: 1, first: null, last: null, first_shown: null, last_shown: null, time_semantics: null, open: [],
});
const result = (cancelled: boolean): FindResult => ({
  hits: [hit("answered")], common: [], searched: ["answered"], no_hit: [], hosts_not_seen: [], total: 4, cancelled,
});
const progress = (id: string): LifeEvent => ({ type: "progress", progress: { queryId: id, relation: "streamed", hits: [hit("streamed")], common: null, searched: 1, total: 4 } });

/** The state after `events`, and every command they gave. */
function after(events: LifeEvent[], from: Life = IDLE): { life: Life; commands: Command[] } {
  let life = from;
  const commands: Command[] = [];
  for (const e of events) {
    const next = step(life, e);
    life = next.life;
    commands.push(...next.commands);
  }
  return { life, commands };
}

/** A done life drawing `run`. */
const runAgain = (run: ReturnType<typeof runOf> & object): Life => ({ phase: "done", run });

// The places a find can be when the analyst presses Cancel. A is the first find, asked in UTC; "A2" and "A3" are A
// asked again; B is a find started between a change of the case and its summary.
const startA: LifeEvent = { type: "start", id: "A", inputs: plain, zone: "UTC" };
const changed: LifeEvent = { type: "case-changed" };
const completedA: LifeEvent[] = [startA, progress("A"), { type: "answer", id: "A", result: result(false) }];
const beforeCancel: Record<string, LifeEvent[]> = {
  "A converting its bounds": [{ type: "start", id: "A", inputs: ranged, zone: "UTC" }],
  "A running": [startA, progress("A")],
  "A out of date, waiting for the summary": [startA, progress("A"), changed],
  "completed A waiting for the summary": [...completedA, changed],
  "B started in the gap, running": [startA, progress("A"), changed, { type: "start", id: "B", inputs: { ...plain, value: "WS01" }, zone: "UTC" }, progress("B")],
  "B started in the gap, converting": [startA, progress("A"), changed, { type: "start", id: "B", inputs: ranged, zone: "UTC" }],
  "completed A asked again, running": [...completedA, changed, { type: "summary", zone: "America/New_York", id: "A2" }, progress("A2")],
  "completed A asked again, out of date again": [...completedA, changed, { type: "summary", zone: "America/New_York", id: "A2" }, changed],
};
const ZONES = ["UTC", "America/New_York", "Europe/Madrid"];
/** Everything that can still arrive after Cancel: summaries in any zone, changes, and the endings of every run there was. */
const late: LifeEvent[] = [
  changed,
  ...ZONES.map((zone, i): LifeEvent => ({ type: "summary", zone, id: `fresh${i}` })),
  ...["A", "A2", "B"].flatMap((id): LifeEvent[] => [
    { type: "converted", id, utc: "2026-01-05T02:15:00.000000Z" },
    progress(id),
    { type: "answer", id, result: result(true) },
    { type: "answer", id, result: result(false) },
    { type: "refused", id, reason: null },
    { type: "refused", id, reason: "not a time the clock showed" },
  ]),
];

describe("find lifecycle", () => {
  // Turns red if any phase Cancel leaves takes a summary or a change of the case (the round-4 finding: the summary
  // arriving before the cancelled answer restarted the find), or if a late ending moves what is drawn to another run.
  it("after_cancel_nothing_asks_again_whatever_arrives_in_whatever_order", () => {
    for (const [name, events] of Object.entries(beforeCancel)) {
      const cancelled = after([...events, { type: "cancel" }]);
      expect(["stopping", "stopped"], name).toContain(cancelled.life.phase);
      const drawn = drawnOf(cancelled.life)!.id;
      const own = runOf(cancelled.life)!.id;
      // Every order of three late events: each step asks for nothing, and the run on screen is still the same one. The
      // one thing that may take its place is the cancelled run's own whole answer, when the cancel reached it finished.
      for (const first of late) {
        for (const second of late) {
          for (const third of late) {
            let life = cancelled.life;
            for (const e of [first, second, third]) {
              const next = step(life, e);
              const shown = drawnOf(next.life);
              const sameRun = shown?.id === drawn || (shown?.id === own && shown.result?.cancelled === false);
              if (next.commands.length > 0 || !sameRun || (next.life.phase !== "stopping" && next.life.phase !== "stopped")) {
                throw new Error(`${name}, then Cancel, then ${JSON.stringify([first, second, third])}: ${JSON.stringify(next)}`);
              }
              life = next.life;
            }
          }
        }
      }
    }
  });

  // Turns red if stopping a run that was asked again drops `held` (the round-5 finding: Cancel during a running refresh
  // switched the tab from A's drawn result to the refresh's partial or empty one).
  it("a_stopped_refresh_keeps_what_was_drawn_before_it", () => {
    const refreshing = after(beforeCancel["completed A asked again, running"]).life;
    expect(refreshing).toMatchObject({ phase: "running", run: { id: "A2" }, held: { id: "A" } });

    // running -> stopping: A is still held, and still what is drawn, though the refresh has streamed a hit of its own.
    const stopping = step(refreshing, { type: "cancel" }).life;
    expect(stopping).toMatchObject({ phase: "stopping", run: { id: "A2", hits: [{ relation: "streamed" }] }, held: { id: "A" } });
    expect(drawnOf(stopping)!.id).toBe("A");
    // stopping -> stopped, by the engine's cancelled answer: the refresh has how far it got; A is still drawn.
    const settled = step(stopping, { type: "answer", id: "A2", result: result(true) }).life;
    expect(settled).toMatchObject({ phase: "stopped", run: { id: "A2", searched: 1, total: 4, result: { cancelled: true } }, held: { id: "A" } });
    expect(drawnOf(settled)!.id).toBe("A");
    // stopping -> stopped, by a refusal or a change of the case in place of that answer: the same.
    const otherEndings: LifeEvent[] = [{ type: "refused", id: "A2", reason: null }, { type: "refused", id: "A2", reason: "in words" }, changed];
    for (const e of otherEndings) {
      const ended = step(stopping, e).life;
      expect(ended, JSON.stringify(e)).toMatchObject({ phase: "stopped", run: { id: "A2" }, held: { id: "A" } });
      expect(drawnOf(ended)!.id, JSON.stringify(e)).toBe("A");
    }
    // The one ending that replaces A: the refresh's whole answer, which is what it was asked for.
    const whole = step(stopping, { type: "answer", id: "A2", result: result(false) }).life;
    expect(whole).toMatchObject({ phase: "stopped", run: { id: "A2", result: { cancelled: false } }, held: null });
    expect(drawnOf(whole)!.id).toBe("A2");

    // A refresh the engine cut short, or stopped without words, with no Cancel pressed: A stays drawn too.
    for (const e of [{ type: "answer", id: "A2", result: result(true) }, { type: "refused", id: "A2", reason: null }] satisfies LifeEvent[]) {
      const ended = step(refreshing, e).life;
      expect(ended, JSON.stringify(e)).toMatchObject({ phase: "stopped", run: { id: "A2" }, held: { id: "A" } });
    }
    // Cancel while the refresh still converts its bounds, and while it waits, out of date again, for the next summary.
    const ranged2: LifeEvent[] = [
      { type: "start", id: "A", inputs: ranged, zone: "UTC" },
      { type: "converted", id: "A", utc: "2026-01-05T02:15:00.000000Z" },
      { type: "converted", id: "A", utc: "2026-01-05T02:16:00.999999Z" },
      { type: "answer", id: "A", result: result(false) },
      changed,
      { type: "summary", zone: "America/New_York", id: "A2" },
    ];
    expect(after(ranged2).life).toMatchObject({ phase: "converting", run: { id: "A2" }, held: { id: "A" } });
    expect(after([...ranged2, { type: "cancel" }]).life).toMatchObject({ phase: "stopped", run: { id: "A2" }, held: { id: "A" } });
    expect(after([...beforeCancel["completed A asked again, out of date again"], { type: "cancel" }]).life).toMatchObject({
      phase: "stopped", run: { id: "A2" }, held: { id: "A" },
    });

    // An ordinary run has nothing held: cancelled mid-stream, it keeps showing what it has streamed.
    const ordinary = step(after(beforeCancel["A running"]).life, { type: "cancel" }).life;
    expect(ordinary).toMatchObject({ phase: "stopping", run: { id: "A", hits: [{ relation: "streamed" }] }, held: null });
    expect(drawnOf(ordinary)!.id).toBe("A");
    expect(step(ordinary, { type: "answer", id: "A", result: result(true) }).life).toMatchObject({
      phase: "stopped", run: { id: "A", hits: [{ relation: "answered" }] }, held: null,
    });
  });

  // Turns red if Cancel leaves a call in flight: it must cancel the run's calls where it has any.
  it("cancel_stops_what_is_in_flight", () => {
    const stopOf = (name: string) => step(after(beforeCancel[name]).life, { type: "cancel" }).commands;
    expect(stopOf("A converting its bounds")).toEqual([{ do: "stop", run: "A" }]);
    expect(stopOf("A running")).toEqual([{ do: "stop", run: "A" }]);
    expect(stopOf("B started in the gap, running")).toEqual([{ do: "stop", run: "B" }]);
    expect(stopOf("completed A asked again, running")).toEqual([{ do: "stop", run: "A2" }]);
    // Out of date already: its calls were stopped when the case changed.
    expect(after(beforeCancel["A out of date, waiting for the summary"]).commands).toContainEqual({ do: "stop", run: "A" });
    expect(stopOf("A out of date, waiting for the summary")).toEqual([]);
  });

  // Turns red if an engine event is taken by its id alone, or by the phase alone: a superseded run's event, an
  // out-of-date run's, and one a phase does not wait for must each leave the state exactly as it was.
  it("an_event_no_phase_waits_for_changes_nothing", () => {
    const endings = (id: string): LifeEvent[] => [
      { type: "converted", id, utc: "2026-01-05T02:15:00.000000Z" },
      progress(id),
      { type: "answer", id, result: result(false) },
      { type: "refused", id, reason: "refused in words" },
    ];
    const unchanged = (name: string, life: Life, events: LifeEvent[]) => {
      for (const e of events) {
        const next = step(life, e);
        expect(next.life, `${name}: ${JSON.stringify(e)}`).toBe(life);
        expect(next.commands, `${name}: ${JSON.stringify(e)}`).toEqual([]);
      }
    };
    for (const [name, events] of Object.entries(beforeCancel)) {
      const { life } = after(events);
      // Another run's events, in every phase.
      unchanged(name, life, endings("someone-else"));
      // The out-of-date run's own events, while it waits for the summary.
      if (life.phase === "awaiting-summary") unchanged(name, life, endings(runOf(life)!.id));
    }
    // B superseded A: nothing of A is taken.
    unchanged("A after B", after(beforeCancel["B started in the gap, running"]).life, endings("A"));
    // A phase takes only what it waits for: no answer or progress while a bound converts, no bound while the find runs.
    const converting = after(beforeCancel["A converting its bounds"]).life;
    unchanged("converting", converting, [progress("A"), { type: "answer", id: "A", result: result(false) }]);
    unchanged("running", after(beforeCancel["A running"]).life, [{ type: "converted", id: "A", utc: "2026-01-05T02:15:00.000000Z" }]);
    // Settled runs take nothing more.
    unchanged("done", after(completedA).life, endings("A"));
    unchanged("stopped", after([...beforeCancel["A converting its bounds"], { type: "cancel" }]).life, endings("A"));
  });

  // Final review I1: the actions on a find (Mark all, Open all, Add as IOC, Highlight) act on the case as it is now, so
  // they are on only while what is drawn was found in it. Turns red if a phase that draws lines from before a change
  // (held through a refresh, out of date waiting for the summary, stopped after the change) says it is current, or if
  // the fresh answer of the case as it is does not make it current again.
  it("what_is_drawn_is_current_only_while_it_was_found_in_the_case_as_it_is", () => {
    const at = (events: LifeEvent[]) => drawnIsCurrent(after(events).life);
    expect(at([])).toBe(false);
    expect(at(completedA)).toBe(true);
    expect(at(beforeCancel["A running"])).toBe(true);
    // Out of date: the whole answer stays drawn, but it is of the case as it was.
    expect(at([...completedA, changed])).toBe(false);
    // Asked again: A is held, drawn, and from before the change, while the refresh streams and after it is stopped.
    const refreshing = beforeCancel["completed A asked again, running"];
    expect(at(refreshing)).toBe(false);
    expect(at([...refreshing, { type: "cancel" }])).toBe(false);
    expect(at([...refreshing, { type: "cancel" }, { type: "answer", id: "A2", result: result(true) }])).toBe(false);
    expect(at([...refreshing, { type: "answer", id: "A2", result: result(true) }])).toBe(false);
    // The refresh's whole answer is of the case as it is: current again, after Cancel too (the stop came too late).
    expect(at([...refreshing, { type: "answer", id: "A2", result: result(false) }])).toBe(true);
    expect(at([...refreshing, { type: "cancel" }, { type: "answer", id: "A2", result: result(false) }])).toBe(true);
    // A run stopped by Cancel is the case's until the case changes after it; then it is not, though nothing asks it again.
    const stoppedA = [startA, progress("A"), { type: "cancel" }, { type: "answer", id: "A", result: result(true) }] satisfies LifeEvent[];
    expect(at(stoppedA)).toBe(true);
    expect(at([...stoppedA, changed])).toBe(false);
    expect(at([startA, progress("A"), { type: "cancel" }, changed])).toBe(false);
    expect(at([...completedA, changed, { type: "cancel" }])).toBe(false);
  });

  // Turns red if the summary asks in the zone the run had (not the summary's), restarts another run than the one out
  // of date, or drops what was drawn before the fresh answer.
  it("the_summary_asks_the_out_of_date_run_again_in_its_zone_and_holds_what_was_drawn", () => {
    const gap = after([...completedA, changed]).life;
    const asked = step(gap, { type: "summary", zone: "America/New_York", id: "A2" });
    expect(asked.commands).toEqual([{ do: "find", run: "A2", request: { value: plain.value, mode: "exact", hosts: [], from: null, to: null, relations: [], break_down: [] }, zone: "America/New_York" }]);
    expect(asked.life).toMatchObject({ phase: "running", run: { id: "A2", zone: "America/New_York", hits: [] }, held: { id: "A" } });
    expect(drawnOf(asked.life)!.id).toBe("A");
    const settled = step(asked.life, { type: "answer", id: "A2", result: result(false) }).life;
    expect(settled).toMatchObject({ phase: "done", run: { id: "A2" } });
    expect(drawnOf(settled)!.id).toBe("A2");

    // Ruling R-13c: B, started in the gap in the old zone, is the one asked again; the bounds are converted in the new zone.
    const b = after([startA, changed, { type: "start", id: "B", inputs: ranged, zone: "UTC" }]);
    const again = step(b.life, { type: "summary", zone: "America/New_York", id: "B2" });
    expect(again.commands).toEqual([
      { do: "stop", run: "B" },
      { do: "convert", run: "B2", text: ranged.from, zone: "America/New_York", end: false },
    ]);
    // A summary in the zone the run asked in asks nothing.
    const sameZone = step(b.life, { type: "summary", zone: "UTC", id: "B3" });
    expect(sameZone.life).toBe(b.life);
    expect(sameZone.commands).toEqual([]);
  });
  it("a common relation in progress is not listed as no hit", () => {
    const note: FindCommon = { relation: "big", rows_at_least: 1_000_000, open: [] };
    const { life } = after([
      startA,
      { type: "progress", progress: { queryId: "A", relation: "big", hits: [], common: note, searched: 1, total: 4 } },
      { type: "progress", progress: { queryId: "A", relation: "empty", hits: [], common: null, searched: 2, total: 4 } },
    ]);
    expect(runOf(life)!.noHit).toEqual(["empty"]);
    expect(runOf(life)!.common).toEqual([note]);
  });

  // Break down: one more find of the same request for the note's relation alone, broken down; its hits take the note's
  // place in the run drawn, and the run's request names it broken down from then on (Mark all and All hits include it).
  it("break_down_asks_the_same_find_for_one_relation_and_replaces_its_note", () => {
    const note: FindCommon = { relation: "big", rows_at_least: 1_000_000, open: [] };
    const withNote: FindResult = { hits: [hit("answered")], common: [note], searched: ["big", "answered"], no_hit: [], hosts_not_seen: ["SRV01"], total: 2, cancelled: false };
    const done = after([startA, { type: "answer", id: "A", result: withNote }]).life;
    // Only a done run takes a break down, and only for a relation it has a note on.
    expect(step(after([startA]).life, { type: "break-down", id: "X", relation: "big" }).commands).toEqual([]);
    expect(step(done, { type: "break-down", id: "X", relation: "answered" }).commands).toEqual([]);
    const asked = step(done, { type: "break-down", id: "X", relation: "big" });
    expect(asked.commands).toEqual([
      {
        do: "break-down", run: "A", id: "X", relation: "big", zone: "UTC",
        request: { value: plain.value, mode: "exact", hosts: [], from: null, to: null, relations: ["big"], break_down: ["big"] },
      },
    ]);
    expect(runOf(asked.life)!.breaking).toEqual(["big"]);
    // Asked twice, it is asked once.
    expect(step(asked.life, { type: "break-down", id: "Y", relation: "big" }).commands).toEqual([]);
    const broken: FindResult = {
      hits: [{ ...hit("big"), host: "SRV01" }], common: [], searched: ["big"], no_hit: [], hosts_not_seen: [], total: 1, cancelled: false,
    };
    const answered = step(asked.life, { type: "broken-down", run: "A", relation: "big", result: broken }).life;
    expect(answered.phase).toBe("done");
    const run = runOf(answered)!;
    expect(run.breaking).toEqual([]);
    expect(run.common).toEqual([]);
    expect(run.result!.common).toEqual([]);
    expect(run.hits.map((h) => h.relation)).toEqual(["big", "answered"]); // in the order the relations were searched
    expect(run.result!.hits).toEqual(run.hits);
    expect(run.result!.hosts_not_seen).toEqual([]); // SRV01 is seen now
    expect(run.request!.break_down).toEqual(["big"]);
    expect(run.request!.relations).toEqual([]);
    // Asked again after a change, the find keeps the relation broken down.
    const again = after([changed, { type: "summary", zone: "UTC", id: "A2" }], answered);
    expect(again.commands).toEqual([{ do: "find", run: "A2", request: { ...run.request!, break_down: ["big"] }, zone: "UTC" }]);
  });

  // The engine leaves off `hosts_not_seen` a host a common relation's sample saw, which the app cannot know of: a break
  // down never adds a host to the list (H would read "searched there, nothing found"), it only removes hosts now hit.
  it("a_break_down_never_adds_hosts_to_not_seen_and_keeps_no_hit_in_searched_order", () => {
    const a: FindCommon = { relation: "a", rows_at_least: 1_000_000, open: [] };
    const b: FindCommon = { relation: "b", rows_at_least: 1_000_000, open: [] };
    const first: FindResult = {
      hits: [{ ...hit("d"), host: "WS01" }], common: [a, b], searched: ["a", "b", "c", "d"], no_hit: ["c"], hosts_not_seen: ["SRV01", "WS02"], total: 4, cancelled: false,
    };
    const asked = after([startA, { type: "answer", id: "A", result: first }, { type: "break-down", id: "X", relation: "a" }]).life;
    // A broken down: no hit at all, and its hosts H and SRV01 not seen in it.
    const none: FindResult = { hits: [], common: [], searched: ["a"], no_hit: ["a"], hosts_not_seen: ["H", "SRV01"], total: 1, cancelled: false };
    const run = runOf(step(asked, { type: "broken-down", run: "A", relation: "a", result: none }).life)!;
    expect(run.result!.hosts_not_seen).toEqual(["SRV01", "WS02"]);
    expect(run.result!.no_hit).toEqual(["a", "c"]);
    expect(run.noHit).toEqual(["a", "c"]);
    // B broken down with a hit on WS02: WS02 is seen now.
    const again = step(runAgain(run), { type: "break-down", id: "Y", relation: "b" }).life;
    const hitB: FindResult = { ...none, hits: [{ ...hit("b"), host: "WS02" }], searched: ["b"], no_hit: [], hosts_not_seen: ["H"] };
    const after2 = runOf(step(again, { type: "broken-down", run: "A", relation: "b", result: hitB }).life)!;
    expect(after2.result!.hosts_not_seen).toEqual(["SRV01"]);
    expect(after2.hits.map((h) => h.relation)).toEqual(["b", "d"]);
  });

  it("a_break_down_is_dropped_when_the_case_changes_or_it_is_refused", () => {
    const note: FindCommon = { relation: "big", rows_at_least: 1_000_000, open: [] };
    const withNote: FindResult = { ...result(false), common: [note], searched: ["big", "answered"] };
    const asked = after([startA, { type: "answer", id: "A", result: withNote }, { type: "break-down", id: "X", relation: "big" }]).life;
    const broken: FindResult = { ...result(false), hits: [hit("big")], common: [], searched: ["big"] };
    // A change stops it; its late answer is not taken.
    const moved = step(asked, changed);
    expect(moved.commands).toEqual([{ do: "stop", run: "A" }]);
    expect(runOf(moved.life)!.breaking).toEqual([]);
    expect(step(moved.life, { type: "broken-down", run: "A", relation: "big", result: broken }).life).toBe(moved.life);
    // Refused in words: the note stays, with the reason.
    const refused = step(asked, { type: "break-refused", run: "A", relation: "big", reason: "no" }).life;
    expect(runOf(refused)!.breaking).toEqual([]);
    expect(runOf(refused)!.common).toEqual([note]);
    expect(runOf(refused)!.breakError).toBe("no");
  });
});
