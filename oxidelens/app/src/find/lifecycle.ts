// The life of a Find tab's run, as one state machine. Everything that happens to a find is an event handed to `step`:
// the analyst starts one or presses Cancel, the engine converts a time bound, sends progress, answers or refuses, the
// case changes, the shell's summary arrives. `step` is the only place that decides what a run becomes and which backend
// calls follow (its commands); `runner.ts` makes those calls and hands their endings back as events. Nothing here calls
// the backend or reads a clock, so every order of events can be tested as data.
//
// The phases:
//
//   idle              no find yet.
//   converting        a time bound is at `zone_to_utc`; nothing was searched.
//   running           `find_run` is streaming.
//   awaiting-summary  a change of the case made the run out of date: its calls are stopped and nothing of it is drawn
//                     any more; it is asked again when the summary arrives, in the zone that summary gives.
//   stopping          the analyst pressed Cancel while it ran: the engine's last account (what it searched) is awaited.
//   stopped           ended by Cancel (or cancelled under it). Final: only a new find leaves it. When the stopped run
//                     was one asked again, the run drawn before it is still `held`, and still what is drawn. `stale`
//                     says the case changed after it stopped (or while it stopped), so what is drawn is no longer the
//                     case's.
//   done              the engine's whole answer is drawn. A change of the case, or a summary in another zone than the
//                     one it asked in (ruling R-13c), asks it again.
//   refused           the engine refused or failed it, in its words. Final.
//
// A done run can have a dataset broken down: the value was found in more than 1,000,000 of its rows, so the engine
// answered a note in its place (`common`), and *Break down* asks the same find (value, mode, hosts, converted bounds) of
// that dataset alone, broken down whatever its count. Its hits take the note's place in the run, and the run's request
// names the dataset broken down from then on, so Mark all, All hits and a find asked again include it. A break down
// belongs to the done run it was asked of: a change of the case or a new find stops it, and its late answer is dropped.
//
// The rules the machine keeps, each in one place:
//
// - An engine event is taken only for the run in the phase that waits for it: a time bound while converting, progress
//   while running, the answer while running or stopping. Any other (a superseded run's, an out-of-date one's, a stopped
//   one's) changes nothing, so it is never drawn.
// - While a run asked again loads, the run drawn before it is `held` and stays on screen until the fresh one settles
//   with an answer of its own. Stopping the fresh run is not that: Cancel never changes which run is drawn. Only the
//   fresh run's whole answer (or its refusal in words) takes the place of what is held.
// - Cancel is final. It stops what is in flight and leaves `stopping` or `stopped`, and neither takes a summary or a
//   change of the case: nothing asks a cancelled run again, whatever arrives afterwards and in whatever order.
// - What is drawn is the case's as it is now (`drawnIsCurrent`) only when no change came after it was found. The actions
//   on a find (Mark all, Open all, Add as IOC, Highlight) act on the case as it is now, so they are off otherwise (final
//   review I1): a held run, an out-of-date one and a stale stopped one are all lines of the case as it was.
import type { FindCommon } from "../contract/generated/FindCommon";
import type { FindHit } from "../contract/generated/FindHit";
import type { FindMode } from "../contract/generated/FindMode";
import type { FindProgress } from "../contract/generated/FindProgress";
import type { FindRequest } from "../contract/generated/FindRequest";
import type { FindResult } from "../contract/generated/FindResult";

/** What the analyst asked for, as typed (the time range in the display zone). */
export interface Inputs {
  value: string;
  mode: FindMode;
  hosts: string[];
  from: string;
  to: string;
  /** The datasets broken down however many rows the value is in: those the analyst broke down on this find. */
  breakDown?: string[];
}

/** One find. `id` is the query id of its `find_run`: its progress events and its answer carry it. */
export interface Run {
  id: string;
  inputs: Inputs;
  /** The display zone it asked in: its bounds were converted from that clock, and its `_shown` times are on it. */
  zone: string;
  /** What `find_run` was asked; null until the time bounds are converted. */
  request: FindRequest | null;
  hits: FindHit[];
  /** The relations found in too many rows to break down: a note each, in place of their hits. */
  common: FindCommon[];
  /** The relations searched without a hit or a note, in the order they were. */
  noHit: string[];
  searched: number;
  /** How many relations the find set out to search; null until the engine says. */
  total: number | null;
  /** The engine's whole answer, once it came. */
  result: FindResult | null;
  /** The engine's refusal or failure, in words. */
  error: string | null;
  /** The relations being broken down (a done run's only). */
  breaking: string[];
  /** Why the last break down was refused, in the engine's words. */
  breakError: string | null;
}

export type Life =
  | { phase: "idle" }
  /** `bound` is the one being converted; `from` is the converted start once `bound` is the end. */
  | { phase: "converting"; run: Run; held: Run | null; bound: "from" | "to"; from: string | null }
  | { phase: "running"; run: Run; held: Run | null }
  /** `run` is the out-of-date run the summary will ask again; `held`, when set, is what is drawn instead of it. */
  | { phase: "awaiting-summary"; run: Run; held: Run | null }
  /** `held`, in both: the run drawn before the stopped one was asked in its place; it stays what is drawn. */
  | { phase: "stopping"; run: Run; held: Run | null }
  | { phase: "stopped"; run: Run; held: Run | null; stale: boolean }
  | { phase: "done"; run: Run }
  | { phase: "refused"; run: Run };

export type LifeEvent =
  /** The analyst asks for a find. `id` is a fresh query id for it; `zone` is the display zone the window has now. */
  | { type: "start"; id: string; inputs: Inputs; zone: string }
  /** `zone_to_utc` answered the bound run `id` was waiting for. */
  | { type: "converted"; id: string; utc: string }
  | { type: "progress"; progress: FindProgress }
  | { type: "answer"; id: string; result: FindResult }
  /** A call of run `id` failed. `reason` is null when it was only stopped (`interrupted`, `superseded`, `no_case`). */
  | { type: "refused"; id: string; reason: string | null }
  | { type: "cancel" }
  /** A `case-changed` that can move what a find reads, or its display zone. */
  | { type: "case-changed" }
  /** The shell's summary arrived, with the case's display zone. `id` is a fresh query id, for a run it asks again. */
  | { type: "summary"; zone: string; id: string }
  /** The tab is going away. */
  | { type: "leave" }
  /** The analyst breaks down `relation`, a note of the done run; `id` is a fresh query id for it. */
  | { type: "break-down"; id: string; relation: string }
  /** The break down of `relation` asked of run `run` answered. */
  | { type: "broken-down"; run: string; relation: string; result: FindResult }
  /** It failed: `reason` is null when it was only stopped. */
  | { type: "break-refused"; run: string; relation: string; reason: string | null };

/** A backend call the runner makes. `run` is the run it belongs to: its ending comes back as an event with that id. */
export type Command =
  | { do: "convert"; run: string; text: string; zone: string; end: boolean }
  | { do: "find"; run: string; request: FindRequest; zone: string }
  /** The find of one relation of `run`, broken down, under query id `id`. */
  | { do: "break-down"; run: string; id: string; relation: string; request: FindRequest; zone: string }
  /** Cancel every call of `run` still in flight. */
  | { do: "stop"; run: string };

export interface Step {
  life: Life;
  commands: Command[];
}

export const IDLE: Life = { phase: "idle" };

/** The run the phase is about; null before the first find. */
export const runOf = (life: Life): Run | null => (life.phase === "idle" ? null : life.run);
/** The run kept on screen while the one asked again in its place loads, and after that one is stopped. */
export const heldOf = (life: Life): Run | null => (life.phase === "idle" || life.phase === "done" || life.phase === "refused" ? null : life.held);
/** What is drawn. */
export const drawnOf = (life: Life): Run | null => heldOf(life) ?? runOf(life);

/** Whether what is drawn was found in the case as it is now, so the actions on its hits can act on it. */
export function drawnIsCurrent(life: Life): boolean {
  switch (life.phase) {
    case "converting":
    case "running":
    case "stopping":
      return life.held === null;
    case "stopped":
      return life.held === null && !life.stale;
    case "done":
    case "refused":
      return true;
    default:
      return false;
  }
}

type InFlight = Extract<Life, { phase: "converting" | "running" }>;
const inFlight = (life: Life): life is InFlight => life.phase === "converting" || life.phase === "running";
const same = (life: Life): Step => ({ life, commands: [] });
/** The cancel of what `life` has in flight (a stopping run's was sent when it was cancelled), break downs included. */
const stops = (life: Life): Command[] =>
  inFlight(life) || (life.phase === "done" && life.run.breaking.length > 0) ? [{ do: "stop", run: life.run.id }] : [];
/** `run` with no break down in flight: what a run that stops being done keeps. */
const unbroken = (run: Run): Run => (run.breaking.length === 0 ? run : { ...run, breaking: [] });

/** A new run's first call: its first time bound to convert, or the find itself when it has none. */
function begin(id: string, inputs: Inputs, zone: string, held: Run | null): Step {
  const run: Run = {
    id, inputs, zone, request: null, hits: [], common: [], noHit: [], searched: 0, total: null, result: null, error: null, breaking: [], breakError: null,
  };
  if (inputs.from !== "") {
    return {
      life: { phase: "converting", run, held, bound: "from", from: null },
      commands: [{ do: "convert", run: id, text: inputs.from, zone, end: false }],
    };
  }
  if (inputs.to !== "") {
    return {
      life: { phase: "converting", run, held, bound: "to", from: null },
      commands: [{ do: "convert", run: id, text: inputs.to, zone, end: true }],
    };
  }
  return search(run, held, null, null);
}

/** The bounds are known: the find is sent. */
function search(run: Run, held: Run | null, from: string | null, to: string | null): Step {
  const request: FindRequest = {
    value: run.inputs.value, mode: run.inputs.mode, hosts: run.inputs.hosts, from, to, relations: [], break_down: run.inputs.breakDown ?? [],
  };
  return { life: { phase: "running", run: { ...run, request }, held }, commands: [{ do: "find", run: run.id, request, zone: run.zone }] };
}

/**
 * The same inputs asked again in `zone` as run `id`, in place of `life`'s run. What is drawn stays until the fresh run
 * settles: the run already held, else `life`'s own when it has anything to show.
 */
function again(life: Extract<Life, { run: Run }>, id: string, zone: string): Step {
  const { run } = life;
  const held = heldOf(life) ?? (run.hits.length > 0 || run.common.length > 0 || run.result !== null ? unbroken(run) : null);
  const fresh = begin(id, run.inputs, zone, held);
  return { life: fresh.life, commands: [...stops(life), ...fresh.commands] };
}

/** The run as the engine's whole answer leaves it. */
const answered = (run: Run, result: FindResult): Run => ({
  ...run, hits: result.hits, common: result.common, noHit: result.no_hit, searched: result.searched.length, total: result.total, result,
});

/**
 * `run` stopped. The run drawn before it (`held`) stays drawn, unless `run` has the engine's whole answer after all (the
 * stop reached a find that had finished): that answer is what it was asked again for, and it is drawn. `stale`: the case
 * changed under it, so what is drawn is of the case as it was.
 */
const stopped = (run: Run, held: Run | null, stale = false): Life => ({
  phase: "stopped", run, held: run.result !== null && !run.result.cancelled ? null : held, stale,
});

/**
 * `run` with its note on `relation` replaced by `got`, the answer of that relation broken down: its hits in the order
 * the relations were searched, the hosts they came from taken off those not seen, and the relation broken down in the
 * run's request.
 */
function brokenDown(run: Run, relation: string, got: FindResult): Run {
  const result = run.result!;
  const rank = (r: string) => {
    const i = result.searched.indexOf(r);
    return i < 0 ? result.searched.length : i;
  };
  const mine = got.hits.filter((h) => h.relation === relation);
  // Stable: each relation's hits keep the engine's order.
  const hits = [...result.hits, ...mine].sort((a, b) => rank(a.relation) - rank(b.relation));
  const seen = new Set(hits.flatMap((h) => (h.host === null ? [] : [h.host])));
  // Never a host added: the engine left off the list every host of a common relation, since it did not look at all of
  // that relation's rows, and the app cannot tell which of those a broken-down relation was the only one to hold. Only
  // hosts now hit come off; the find run again gives the engine's whole answer.
  const hostsNotSeen = result.hosts_not_seen.filter((h) => !seen.has(h));
  const common = result.common.filter((c) => c.relation !== relation);
  const noHit = mine.length === 0 ? [...result.no_hit, relation].sort((a, b) => rank(a) - rank(b)) : result.no_hit;
  const breakDown = [...(run.inputs.breakDown ?? []), relation];
  return {
    ...run,
    inputs: { ...run.inputs, breakDown },
    request: { ...run.request!, break_down: [...run.request!.break_down, relation] },
    hits, common, noHit,
    result: { ...result, hits, common, no_hit: noHit, hosts_not_seen: hostsNotSeen },
    breaking: run.breaking.filter((r) => r !== relation),
    breakError: null,
  };
}

/** What `event` makes of `life`, and the backend calls that follow. An event `life` does not wait for returns it as it is. */
export function step(life: Life, event: LifeEvent): Step {
  switch (event.type) {
    case "start": {
      const fresh = begin(event.id, event.inputs, event.zone, null);
      return { life: fresh.life, commands: [...stops(life), ...fresh.commands] };
    }
    case "leave":
      return { life: IDLE, commands: stops(life) };

    case "cancel":
      switch (life.phase) {
        case "converting":
          // Nothing was searched, and the bound's answer, whatever it is, is no longer waited for.
          return { life: stopped(life.run, life.held), commands: stops(life) };
        case "running":
          return { life: { phase: "stopping", run: life.run, held: life.held }, commands: stops(life) };
        case "awaiting-summary":
          // Nothing runs: the run is not asked again. What is drawn is from before the change.
          return same(stopped(life.run, life.held, true));
        default:
          return same(life);
      }

    case "case-changed":
      switch (life.phase) {
        case "converting":
        case "running":
          return { life: { phase: "awaiting-summary", run: life.run, held: life.held }, commands: stops(life) };
        case "done":
          // A break down in flight is of the case as it was: it is stopped.
          return { life: { phase: "awaiting-summary", run: unbroken(life.run), held: null }, commands: stops(life) };
        case "stopping":
          // The account still awaited is of the case as it was: it is not taken. What is drawn stays, stopped.
          return same(stopped(life.run, life.held, true));
        case "stopped":
          // Cancel is final: nothing asks it again, but what is drawn is no longer the case's.
          return life.stale ? same(life) : same({ ...life, stale: true });
        default:
          return same(life);
      }

    case "summary":
      switch (life.phase) {
        case "awaiting-summary":
          return again(life, event.id, event.zone);
        case "converting":
        case "running":
        case "done":
          // Ruling R-13c: a run asked in another zone than the case now has (started before the summary gave it).
          return life.run.zone === event.zone ? same(life) : again(life, event.id, event.zone);
        default:
          return same(life);
      }

    case "converted":
      if (life.phase !== "converting" || life.run.id !== event.id) return same(life);
      if (life.bound === "to") return search(life.run, life.held, life.from, event.utc);
      if (life.run.inputs.to === "") return search(life.run, life.held, event.utc, null);
      return {
        life: { ...life, bound: "to", from: event.utc },
        commands: [{ do: "convert", run: life.run.id, text: life.run.inputs.to, zone: life.run.zone, end: true }],
      };

    case "progress": {
      const p = event.progress;
      if (life.phase !== "running" || life.run.id !== p.queryId) return same(life);
      const { run } = life;
      return same({
        ...life,
        run: {
          ...run, hits: [...run.hits, ...p.hits], common: p.common === null ? run.common : [...run.common, p.common],
          // A relation with a note was found, in too many rows: it is not one with no hit.
          noHit: p.hits.length === 0 && p.common === null ? [...run.noHit, p.relation] : run.noHit,
          searched: p.searched, total: p.total,
        },
      });
    }

    case "answer":
      if ((life.phase !== "running" && life.phase !== "stopping") || life.run.id !== event.id) return same(life);
      // An answer the engine cut short is a stopped find, whoever stopped it; one awaited after Cancel is too.
      return same(
        life.phase === "stopping" || event.result.cancelled
          ? stopped(answered(life.run, event.result), life.held)
          : { phase: "done", run: answered(life.run, event.result) },
      );

    case "refused":
      if (!(inFlight(life) || life.phase === "stopping") || life.run.id !== event.id) return same(life);
      // After Cancel, or stopped without words: a stopped find, never an error.
      if (life.phase === "stopping" || event.reason === null) return same(stopped(life.run, life.held));
      return same({ phase: "refused", run: { ...life.run, error: event.reason } });

    case "break-down": {
      if (life.phase !== "done") return same(life);
      const { run } = life;
      if (run.breaking.includes(event.relation) || !run.common.some((c) => c.relation === event.relation)) return same(life);
      const request: FindRequest = { ...run.request!, relations: [event.relation], break_down: [event.relation] };
      return {
        life: { phase: "done", run: { ...run, breaking: [...run.breaking, event.relation], breakError: null } },
        commands: [{ do: "break-down", run: run.id, id: event.id, relation: event.relation, request, zone: run.zone }],
      };
    }

    case "broken-down":
    case "break-refused": {
      if (life.phase !== "done" || life.run.id !== event.run || !life.run.breaking.includes(event.relation)) return same(life);
      const { run } = life;
      if (event.type === "broken-down" && !event.result.cancelled) return same({ phase: "done", run: brokenDown(run, event.relation, event.result) });
      const reason = event.type === "break-refused" ? event.reason : null;
      return same({ phase: "done", run: { ...run, breaking: run.breaking.filter((r) => r !== event.relation), breakError: reason ?? run.breakError } });
    }
  }
}
