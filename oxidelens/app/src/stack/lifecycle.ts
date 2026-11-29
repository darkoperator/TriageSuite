// The life of a Stack tab's stack, as one state machine, built as the Find and SQL tabs' are (`find/lifecycle.ts`,
// `sql/lifecycle.ts`). Everything that happens to a stack is an event handed to `step`: the analyst asks for one (K, a
// column added or removed, the order, the filter it is over), asks for more or presses Cancel, the engine answers a
// page or refuses, the case changes, the shell's summary arrives with the display zone. `step` is the only place that
// decides what a stack becomes and which backend calls follow (its commands); `runner.ts` makes those calls and hands
// their endings back as events. Nothing here calls the backend or reads a clock, so every order of events can be
// tested as data.
//
// A stack is read a page at a time (`stack` takes at most `MAX_LIMIT` combinations): the first page, then one more each
// time the analyst asks (*Show more*), while the engine says more follow.
//
// The phases:
//
//   idle              nothing asked yet.
//   running           a page is being read (the first, one more, or the pages of a stack asked again).
//   awaiting-summary  a change of the case made what is drawn out of date: its call is stopped, and it is asked again
//                     when the summary arrives, in the zone that summary gives (first and last seen are `_shown` in it).
//   stopped           ended by Cancel, or stopped under it without words. Final: only a new stack leaves it. `stale`
//                     says the case changed after it stopped, so its rows are no longer the case's.
//   done              every page asked for is drawn. A change of the case, or a summary in another zone than the one
//                     it asked in, asks it again.
//   refused           the engine refused or failed it, in its words. A change of the case asks it again (a column it
//                     named may have been declared since).
//
// The rules the machine keeps, each in one place:
//
// - A page is taken only by the running stack it was asked for, at the offset it is waiting for. Any other (a superseded
//   stack's, a stopped one's, one asked again) changes nothing, so it is never drawn.
// - While a stack asked again loads, the stack drawn before it is `held` and stays on screen until the fresh one has
//   read as many rows as it had, or is refused in words. Cancel never changes which stack is drawn.
// - What is drawn is the case's as it is now (`drawnIsCurrent`) only when no change came after it was read: actions on
//   its rows (opening a value's rows by its key) are off otherwise (the Task 13 lesson).
// - Cancel is final. It stops what is in flight, and nothing asks a stopped stack again, whatever arrives afterwards.
import type { GridState } from "../contract/generated/GridState";
import type { Stack } from "../contract/generated/Stack";
import type { StackOrder } from "../contract/generated/StackOrder";
import type { StackRow } from "../contract/generated/StackRow";
import { MAX_LIMIT } from "../contract/generated/limits";

/** How many combinations one page reads. */
export const PAGE = MAX_LIMIT;

/** What the analyst asked for: the columns stacked, over which rows, in which order. */
export interface Request {
  state: GridState;
  by: string[];
  order: StackOrder;
}

/** The engine's account of the whole stack, from its last page: everything of `Stack` but the rows. */
export type Account = Omit<Stack, "rows">;

/** One stack. `id` names it; each of its pages is a call of its own. */
export interface Run {
  id: string;
  request: Request;
  /** The display zone it asked in: its first and last seen are `_shown` on that clock. */
  zone: string;
  /** How many combinations it reads before it is done: a page, and a page more for each *Show more*. */
  want: number;
  rows: StackRow[];
  /** The last page's account; null before the first page. */
  account: Account | null;
  /** The engine's refusal or failure, in words. */
  error: string | null;
}

export type Life =
  | { phase: "idle" }
  | { phase: "running"; run: Run; held: Run | null }
  /** `run` is the out-of-date stack the summary will ask again; `held`, when set, is what is drawn instead of it. */
  | { phase: "awaiting-summary"; run: Run; held: Run | null }
  /** `held`: the stack drawn before the stopped one was asked in its place; it stays what is drawn. */
  | { phase: "stopped"; run: Run; held: Run | null; stale: boolean }
  | { phase: "done"; run: Run }
  | { phase: "refused"; run: Run };

export type LifeEvent =
  /** The analyst asks for a stack. `id` is a fresh id for it; `zone` is the display zone the window has now. */
  | { type: "start"; id: string; request: Request; zone: string }
  /** A page of stack `id`, read from `offset`. */
  | { type: "page"; id: string; offset: number; stack: Stack }
  /** A page of stack `id` failed. `reason` is null when it was only stopped (`interrupted`, `superseded`, `no_case`). */
  | { type: "refused"; id: string; reason: string | null }
  /** *Show more*. */
  | { type: "more" }
  | { type: "cancel" }
  /** A `case-changed` that can move what a stack counts, or its display zone. */
  | { type: "case-changed" }
  /** The shell's summary arrived, with the case's display zone. `id` is a fresh id, for a stack it asks again. */
  | { type: "summary"; zone: string; id: string }
  /** The tab is going away. */
  | { type: "leave" };

/** A backend call the runner makes. `run` is the stack it belongs to: its ending comes back as an event with that id. */
export type Command =
  | { do: "page"; run: string; request: Request; zone: string; offset: number; limit: number }
  /** Cancel every call of `run` still in flight. */
  | { do: "stop"; run: string };

export interface Step {
  life: Life;
  commands: Command[];
}

export const IDLE: Life = { phase: "idle" };

/** The stack the phase is about; null before the first. */
export const runOf = (life: Life): Run | null => (life.phase === "idle" ? null : life.run);
/** The stack kept on screen while the one asked again in its place loads, and after that one is stopped. */
export const heldOf = (life: Life): Run | null => (life.phase === "idle" || life.phase === "done" || life.phase === "refused" ? null : life.held);
/** What is drawn. */
export const drawnOf = (life: Life): Run | null => heldOf(life) ?? runOf(life);

/** Whether what is drawn was read from the case as it is now, so its rows can be acted on (their keys opened). */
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

/** The page from `offset` that `run` asks for next: at most `PAGE` combinations, and no more than it wants. */
const pageOf = (run: Run, offset: number): Command => ({
  do: "page", run: run.id, request: run.request, zone: run.zone, offset, limit: Math.min(PAGE, run.want - offset),
});

/** A new stack of `request` as `id`, reading `want` rows, its first page asked; `held` stays drawn until it settles. */
function begin(id: string, request: Request, zone: string, want: number, held: Run | null): Step {
  const run: Run = { id, request, zone, want, rows: [], account: null, error: null };
  return { life: { phase: "running", run, held }, commands: [pageOf(run, 0)] };
}

/**
 * The same request asked again as `id`, in `zone`, in place of `life`'s stack, reading as many rows as it had. What is
 * drawn stays until the fresh stack settles: the stack already held, else `life`'s own when it has a page or a refusal.
 */
function again(life: Extract<Life, { run: Run }>, id: string, zone: string): Step {
  const { run } = life;
  const held = heldOf(life) ?? (run.account !== null || run.error !== null ? run : null);
  const fresh = begin(id, run.request, zone, Math.max(PAGE, run.rows.length), held);
  return { life: fresh.life, commands: [...stops(life), ...fresh.commands] };
}

/** `run` with the page `stack` added. */
const paged = (run: Run, stack: Stack): Run => {
  const { rows, ...account } = stack;
  return { ...run, rows: [...run.rows, ...rows], account };
};

/** What `event` makes of `life`, and the backend calls that follow. An event `life` does not wait for returns it as it is. */
export function step(life: Life, event: LifeEvent): Step {
  switch (event.type) {
    case "start": {
      const fresh = begin(event.id, event.request, event.zone, PAGE, null);
      return { life: fresh.life, commands: [...stops(life), ...fresh.commands] };
    }
    case "leave":
      return { life: IDLE, commands: stops(life) };

    case "more": {
      if (life.phase !== "done" || life.run.account?.truncated !== true) return same(life);
      const run = { ...life.run, want: life.run.rows.length + PAGE };
      return { life: { phase: "running", run, held: null }, commands: [pageOf(run, run.rows.length)] };
    }

    case "cancel":
      switch (life.phase) {
        case "running":
          return { life: { phase: "stopped", run: life.run, held: life.held, stale: false }, commands: stops(life) };
        case "awaiting-summary":
          // Nothing runs: it is not asked again. What is drawn is from before the change.
          return same({ phase: "stopped", run: life.run, held: life.held, stale: true });
        default:
          return same(life);
      }

    case "case-changed":
      switch (life.phase) {
        case "running":
          return { life: { phase: "awaiting-summary", run: life.run, held: life.held }, commands: stops(life) };
        case "done":
        case "refused":
          return same({ phase: "awaiting-summary", run: life.run, held: null });
        case "stopped":
          // Cancel is final: nothing asks it again, but its rows are no longer the case's.
          return life.stale ? same(life) : same({ ...life, stale: true });
        default:
          return same(life);
      }

    case "summary":
      switch (life.phase) {
        case "awaiting-summary":
          return again(life, event.id, event.zone);
        case "running":
        case "done":
        case "refused":
          // A stack asked in another zone than the case now has (started before the summary gave it).
          return life.run.zone === event.zone ? same(life) : again(life, event.id, event.zone);
        default:
          return same(life);
      }

    case "page": {
      if (life.phase !== "running" || life.run.id !== event.id || event.offset !== life.run.rows.length) return same(life);
      const run = paged(life.run, event.stack);
      // An empty page cannot move on: whatever it says, the stack ends there.
      if (event.stack.truncated && run.rows.length < run.want && event.stack.rows.length > 0) {
        return { life: { phase: "running", run, held: life.held }, commands: [pageOf(run, run.rows.length)] };
      }
      return same({ phase: "done", run });
    }

    case "refused":
      if (life.phase !== "running" || life.run.id !== event.id) return same(life);
      // Stopped without words (a newer stack on the slot, a closed case): a stopped stack, never an error.
      if (event.reason === null) return same({ phase: "stopped", run: life.run, held: life.held, stale: false });
      return same({ phase: "refused", run: { ...life.run, error: event.reason } });
  }
}
