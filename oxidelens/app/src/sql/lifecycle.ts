// The life of a SQL tab's run, as one state machine, built as the Find tab's is (`find/lifecycle.ts`). Everything that
// happens to a run is an event handed to `step`: the analyst runs the text or presses Cancel, the engine answers a page
// or refuses, the case changes, the tab is shown. `step` is the only place that decides what a run becomes and which
// backend calls follow (its commands); `runner.ts` makes those calls and hands their endings back as events. Nothing
// here calls the backend or reads a clock, so every order of events can be tested as data.
//
// A run reads its rows a page at a time (`sql_run` takes at most `MAX_LIMIT` rows), one page after another, until it
// holds the limit the analyst chose or the engine says there are no more.
//
// The phases:
//
//   idle      nothing was run yet.
//   running   pages are being read.
//   outdated  the case changed while the tab was hidden: what is drawn stays, and the run is asked again when the tab is
//             shown. Nothing runs meanwhile.
//   stopped   ended by Cancel, or stopped under it without words. Final: only a new run leaves it. `stale` says the
//             case changed after it stopped (or while it waited, out of date), so its rows are no longer the case's.
//   done      every page the run wanted is drawn. A change of the case asks it again.
//   refused   the engine refused or failed it, in its words. Only a new run, or a change of the case (which may have
//             brought what it lacked: a relation loaded), leaves it.
//
// The rules the machine keeps, each in one place:
//
// - A page is taken only by the running run it was asked for, at the offset it is waiting for. Any other (a superseded
//   run's, a stopped one's, a page asked again) changes nothing, so it is never drawn.
// - A change of the case makes what is drawn out of date, whatever its kind: a query can read any of the case's own
//   tables (`ox.*`), the display zone in `ox.setting` among them, so every write can move its answer. The query's own
//   times are shown as typed (`SqlResult`: an instant as UTC, a TIMESTAMP as written and zone-unknown), so a new
//   display zone changes nothing drawn but is a change like any other.
// - While a run asked again loads, the run drawn before it is `held` and stays on screen until the fresh one settles
//   with its whole answer, or with a refusal in words. Stopping the fresh run is not that: Cancel never changes which
//   run is drawn.
// - A refused run is asked again by a change of the case, as a done one is: the relation it named may have been loaded
//   since. Its refusal stays drawn until the fresh run settles.
// - Cancel is final. It stops what is in flight, and nothing asks a stopped run again, whatever arrives afterwards.
// - What is drawn is the case's as it is now (`drawnIsCurrent`) only when no change came after it was read. The row
//   actions (S, U, M on `_ox_row`) and Export CSV (which runs the query again) act on the case as it is now, so they
//   are off otherwise (final review I2).
import type { SqlResult } from "../contract/generated/SqlResult";
import type { TimeSemantics } from "../contract/generated/TimeSemantics";
import { MAX_LIMIT } from "../contract/generated/limits";

/** What the analyst ran: the text, the placeholders' values as typed, and how many rows to read. */
export interface Request {
  sql: string;
  params: Record<string, string>;
  limit: number;
}

/** One run. `id` names it; each of its pages is a call of its own. */
export interface Run {
  id: string;
  request: Request;
  /** The engine's columns, types and row-id column, from the first page; empty until it comes. */
  columns: string[];
  types: string[];
  /** What each column's times are, the engine's word (ruling R-F1); from the first page. */
  timeSemantics: Array<TimeSemantics | null>;
  rowIdColumn: number | null;
  rows: Array<Array<string | null>>;
  /** Pages answered so far. */
  pages: number;
  /** More rows exist past what was read. */
  truncated: boolean;
  /** Some cell was cut at the engine's cap. */
  clipped: boolean;
  /** Milliseconds from the first page asked to the last answered, as the runner measured them; null before any. */
  ms: number | null;
  /** The engine's refusal or failure, in words. */
  error: string | null;
}

export type Life =
  | { phase: "idle" }
  | { phase: "running"; run: Run; held: Run | null }
  /** `run` is the out-of-date run the tab asks again once shown; `held`, when set, is what is drawn instead of it. */
  | { phase: "outdated"; run: Run; held: Run | null }
  | { phase: "stopped"; run: Run; held: Run | null; stale: boolean }
  | { phase: "done"; run: Run }
  | { phase: "refused"; run: Run };

export type LifeEvent =
  /** The analyst runs `request`; `id` is a fresh id for it. */
  | { type: "start"; id: string; request: Request }
  /** A page of run `id`, read from `offset`, and how long the run has taken so far. */
  | { type: "page"; id: string; offset: number; result: SqlResult; ms: number }
  /** A page of run `id` failed. `reason` is null when it was only stopped (`interrupted`, `superseded`, `no_case`). */
  | { type: "refused"; id: string; reason: string | null }
  | { type: "cancel" }
  /** A `case-changed`. `id` is a fresh id, for a run it asks again; `shown` is whether the tab is on screen. */
  | { type: "case-changed"; id: string; shown: boolean }
  /** The tab came on screen. `id` is a fresh id, for a run it asks again. */
  | { type: "shown"; id: string }
  /** The tab is going away. */
  | { type: "leave" }
  /** Another text was loaded into the tab (a notebook query): the old text's run stops and nothing of it stays drawn. */
  | { type: "clear" };

/** A backend call the runner makes. `run` is the run it belongs to: its ending comes back as an event with that id. */
export type Command =
  | { do: "page"; run: string; request: Request; offset: number; limit: number }
  /** Cancel every call of `run` still in flight. */
  | { do: "stop"; run: string };

export interface Step {
  life: Life;
  commands: Command[];
}

export const IDLE: Life = { phase: "idle" };

/** The run the phase is about; null before the first run. */
export const runOf = (life: Life): Run | null => (life.phase === "idle" ? null : life.run);
/** The run kept on screen while the one asked again in its place loads, and after that one is stopped. */
export const heldOf = (life: Life): Run | null => (life.phase === "idle" || life.phase === "done" || life.phase === "refused" ? null : life.held);
/** What is drawn. */
export const drawnOf = (life: Life): Run | null => heldOf(life) ?? runOf(life);

/** Whether what is drawn was read from the case as it is now, so its rows can be acted on and the query exported. */
export function drawnIsCurrent(life: Life): boolean {
  switch (life.phase) {
    case "running":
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

const same = (life: Life): Step => ({ life, commands: [] });
/** The cancel of what `life` has in flight. */
const stops = (life: Life): Command[] => (life.phase === "running" ? [{ do: "stop", run: life.run.id }] : []);

/** The page from `offset` that `run` asks for next: at most `MAX_LIMIT` rows, and no more than its limit leaves. */
const pageOf = (run: Run, offset: number): Command => ({
  do: "page", run: run.id, request: run.request, offset, limit: Math.min(MAX_LIMIT, run.request.limit - offset),
});

/** A new run of `request` as `id`, its first page asked; `held` stays drawn until it settles. */
function begin(id: string, request: Request, held: Run | null): Step {
  const run: Run = {
    id, request, columns: [], types: [], timeSemantics: [], rowIdColumn: null, rows: [], pages: 0, truncated: false, clipped: false, ms: null, error: null,
  };
  return { life: { phase: "running", run, held }, commands: [pageOf(run, 0)] };
}

/**
 * The same request asked again as run `id`, in place of `life`'s run. What is drawn stays until the fresh run settles:
 * the run already held, else `life`'s own when it has a page or a refusal to show.
 */
function again(life: Extract<Life, { run: Run }>, id: string): Step {
  const { run } = life;
  const held = heldOf(life) ?? (run.pages > 0 || run.error !== null ? run : null);
  const fresh = begin(id, run.request, held);
  return { life: fresh.life, commands: [...stops(life), ...fresh.commands] };
}

/** `run` with the page that `result` is added. */
const paged = (run: Run, result: SqlResult, ms: number): Run => ({
  ...run,
  columns: run.pages === 0 ? result.columns : run.columns,
  types: run.pages === 0 ? result.types : run.types,
  timeSemantics: run.pages === 0 ? result.time_semantics : run.timeSemantics,
  rowIdColumn: run.pages === 0 ? result.row_id_column : run.rowIdColumn,
  rows: [...run.rows, ...result.rows],
  pages: run.pages + 1,
  truncated: result.truncated,
  clipped: run.clipped || result.cells_clipped,
  ms,
});

/** What `event` makes of `life`, and the backend calls that follow. An event `life` does not wait for returns it as it is. */
export function step(life: Life, event: LifeEvent): Step {
  switch (event.type) {
    case "start": {
      const fresh = begin(event.id, event.request, null);
      return { life: fresh.life, commands: [...stops(life), ...fresh.commands] };
    }
    case "leave":
    case "clear":
      return { life: IDLE, commands: stops(life) };

    case "cancel":
      switch (life.phase) {
        case "running":
          return { life: { phase: "stopped", run: life.run, held: life.held, stale: false }, commands: stops(life) };
        case "outdated":
          // Nothing runs: the run is not asked again when the tab is shown. What is drawn is from before the change.
          return same({ phase: "stopped", run: life.run, held: life.held, stale: true });
        default:
          return same(life);
      }

    case "case-changed":
      switch (life.phase) {
        case "running":
          return event.shown ? again(life, event.id) : { life: { phase: "outdated", run: life.run, held: life.held }, commands: stops(life) };
        case "done":
        case "refused":
          return event.shown ? again(life, event.id) : same({ phase: "outdated", run: life.run, held: null });
        case "stopped":
          // Cancel is final: nothing asks it again, but its rows are no longer the case's.
          return life.stale ? same(life) : same({ ...life, stale: true });
        default:
          // Outdated already, or nothing drawn.
          return same(life);
      }

    case "shown":
      return life.phase === "outdated" ? again(life, event.id) : same(life);

    case "page": {
      if (life.phase !== "running" || life.run.id !== event.id || event.offset !== life.run.rows.length) return same(life);
      const run = paged(life.run, event.result, event.ms);
      const read = run.rows.length;
      // An empty page cannot move on: whatever it says, the run ends there.
      if (run.truncated && read < run.request.limit && event.result.rows.length > 0) {
        return { life: { phase: "running", run, held: life.held }, commands: [pageOf(run, read)] };
      }
      return same({ phase: "done", run });
    }

    case "refused":
      if (life.phase !== "running" || life.run.id !== event.id) return same(life);
      // Stopped without words (a newer query, a closed case): a stopped run, never an error.
      if (event.reason === null) return same({ phase: "stopped", run: life.run, held: life.held, stale: false });
      return same({ phase: "refused", run: { ...life.run, error: event.reason } });
  }
}
