// The life of the Review tab, as one state machine, built as the Find, Stack and SQL tabs' are (`find/lifecycle.ts`).
// Everything that happens to the tab is an event handed to `step`: the analyst reads the queue (opening the tab, a
// filter), selects an item, decides it (A, E, R or a button) or opens a proposal's editor, the engine answers a page,
// a decision or a refusal, the case changes. `step` is the only place that decides what the tab becomes and which
// backend calls follow (its commands); `useReview.ts` makes those calls and hands their endings back as events.
// Nothing here calls the backend or reads a clock, so every order of events can be tested as data.
//
// The queue's phases:
//
//   idle      nothing read yet.
//   reading   a page of the queue is being read. When it is the same queue read again (a change of the case, the tab
//             shown again, a refusal that may have changed an item), the lines drawn before it are `held` and stay on
//             screen until it answers.
//   shown     the engine's page is drawn.
//   stopped   a read stopped without words (the case closing): its held lines stay, of the case as it was.
//   refused   the engine refused or failed the read, in its words; nothing is drawn.
//
// Beside the phase the tab keeps the selected item (by its ref, `kind:id`, never by its place), the decision in flight,
// the engine's last refusal with the item it was about, and the item whose editor the right pane shows.
//
// The rules the machine keeps, each in one place:
//
// - A page is taken only by the read in the phase that waits for it; any other (an earlier filter's, one read again
//   since) changes nothing, so it is never drawn.
// - The selection follows the item, not the line: a re-read keeps it on the same ref wherever that now is, and when the
//   item is gone, on the item now in its place.
// - Nothing is decided over held lines (step 4 rule I1): while what is drawn is from before a change (`drawnIsCurrent`
//   false), and while a decision runs, A, E and R do nothing (`actionsLive`).
// - A decided item hands the selection to the next item (else the one before), so A, A, A walks the queue.
// - A refusal stays under the item it was for until that item is decided again; the queue is read again after it,
//   because a refused accept can still have changed the item (a proposal found stale is stored stale).
// - A stale proposal can only be rejected: its accept, and so Accept and edit, is off (`acceptLive`).
import type { Listing } from "../contract/generated/Listing";
import type { ReviewItem } from "../contract/generated/ReviewItem";
import type { ReviewKind } from "../contract/generated/ReviewKind";
import type { ReviewRef } from "../contract/generated/ReviewRef";
import type { JsonValue } from "../contract/generated/serde_json/JsonValue";
import { MAX_LIMIT } from "../contract/generated/limits";

/** How many items one read of the queue asks for. */
export const PAGE = MAX_LIMIT;

/** What the queue is narrowed to: the engine applies both. */
export interface Filters {
  kind: ReviewKind | null;
  agent: string | null;
}

/** One read of the queue. `id` names it; its page and its refusal carry it. */
export interface Run {
  id: string;
  filters: Filters;
  items: ReviewItem[];
  /** More wait than the page holds. */
  truncated: boolean;
  /** The engine's refusal or failure, in words. */
  error: string | null;
}

export type Life =
  | { phase: "idle" }
  | { phase: "reading"; run: Run; held: Run | null }
  | { phase: "shown"; run: Run }
  | { phase: "stopped"; run: Run }
  | { phase: "refused"; run: Run };

/** A decision in flight: on which item, accept or reject, with the analyst's values (a proposal's Accept and edit). */
export interface Decision {
  item: ReviewRef;
  accept: boolean;
  edited: JsonValue | null;
  /** Accept and edit of an entry or a record: its editor opens once it is accepted. */
  edit: boolean;
}

export interface State {
  life: Life;
  /** The selected item's ref (`keyOf`). */
  selected: string | null;
  deciding: Decision | null;
  /** The engine's last refusal of a decision, under the item it was about. */
  refusal: { key: string; text: string } | null;
  /** The item whose editor the right pane shows: an accepted entry or record, or a proposal being edited. */
  editing: ReviewRef | null;
}

export type LifeEvent =
  /** Read the queue narrowed to `filters` (the tab shown, a filter changed). `id` is a fresh id for the read. */
  | { type: "read"; id: string; filters: Filters }
  /** A `case-changed` that can move the queue: the same queue is read again as `id`. */
  | { type: "case-changed"; id: string }
  | { type: "page"; id: string; listing: Listing<ReviewItem> }
  /** Read `id` failed. `reason` is null when it was only stopped (`interrupted`, `superseded`, `no_case`). */
  | { type: "read-failed"; id: string; reason: string | null }
  | { type: "select"; key: string }
  /** ↑ (-1) or ↓ (+1) through the drawn list. */
  | { type: "move"; delta: 1 | -1 }
  /** A, R, E or a button, on item `key`. */
  | { type: "decide"; key: string; accept: boolean; edit: boolean; edited: JsonValue | null }
  /** E on a proposal: its editor opens, pre-filled; nothing is decided until it is saved. */
  | { type: "edit-proposal"; key: string }
  | { type: "decided"; key: string }
  /** The decision on `key` failed. `reason` null: stopped without words. `id` is a fresh id for the re-read. */
  | { type: "decide-failed"; key: string; reason: string | null; id: string }
  | { type: "close-editor" }
  /** The tab is going away. */
  | { type: "leave" };

/** A backend call `useReview.ts` makes. A read's ending comes back as an event with its `run` id. */
export type Command =
  | { do: "read"; run: string; filters: Filters; limit: number }
  /** Cancel every call of read `run` still in flight. */
  | { do: "stop"; run: string }
  | { do: "decide"; item: ReviewRef; accept: boolean; edited: JsonValue | null };

export interface Step {
  state: State;
  commands: Command[];
}

export const IDLE: State = { life: { phase: "idle" }, selected: null, deciding: null, refusal: null, editing: null };

/** An item's ref as one string: `entry:E-2`, `batch:1`. */
export const keyOf = (ref: ReviewRef): string => `${ref.kind}:${ref.id}`;

/** The read the lines on screen came from; null when nothing is drawn. */
export function drawnOf(state: State): Run | null {
  const life = state.life;
  switch (life.phase) {
    case "reading":
      return life.held;
    case "shown":
    case "stopped":
      return life.run;
    default:
      return null;
  }
}

/** Whether what is drawn was read from the case as it is now. */
export function drawnIsCurrent(state: State): boolean {
  return state.life.phase === "shown";
}

/** The drawn item `key` names; null when it is not drawn. */
export const drawnItem = (state: State, key: string | null): ReviewItem | null =>
  key === null ? null : (drawnOf(state)?.items.find((i) => keyOf(i.item) === key) ?? null);

/** Whether item `key` can be decided now: it is drawn, of the case as it is, and no other decision runs. */
export const actionsLive = (state: State, key: string | null): boolean =>
  drawnIsCurrent(state) && state.deciding === null && drawnItem(state, key) !== null;

/** Whether item `key` can be accepted now: as `actionsLive`, and it is not a stale proposal (the engine's state). */
export const acceptLive = (state: State, key: string | null): boolean =>
  actionsLive(state, key) && drawnItem(state, key)?.state !== "stale";

const same = (state: State): Step => ({ state, commands: [] });
/** The cancel of the read `state` has in flight. */
const stops = (state: State): Command[] => (state.life.phase === "reading" ? [{ do: "stop", run: state.life.run.id }] : []);
const filtersOf = (state: State): Filters | null => (state.life.phase === "idle" ? null : state.life.run.filters);
const sameFilters = (a: Filters, b: Filters) => a.kind === b.kind && a.agent === b.agent;

/** A read of `filters` as `id`; the lines drawn now stay while it reads when they are of the same queue. */
function read(state: State, id: string, filters: Filters): Step {
  const drawn = drawnOf(state);
  const held = drawn !== null && sameFilters(drawn.filters, filters) ? drawn : null;
  const run: Run = { id, filters, items: [], truncated: false, error: null };
  return {
    state: { ...state, life: { phase: "reading", run, held } },
    commands: [...stops(state), { do: "read", run: id, filters, limit: PAGE }],
  };
}

/** The selection once `items` replace `before`: the same ref, else the item now in its place, else the first. */
function reselect(selected: string | null, before: ReviewItem[], items: ReviewItem[]): string | null {
  if (items.length === 0) return null;
  const keys = items.map((i) => keyOf(i.item));
  if (selected !== null && keys.includes(selected)) return selected;
  const at = selected === null ? -1 : before.findIndex((i) => keyOf(i.item) === selected);
  return at < 0 ? keys[0] : keys[Math.min(at, keys.length - 1)];
}

/** The item after `key` in the drawn list, else the one before it; `key` itself when it is the only one. */
function nextAfter(state: State, key: string): string | null {
  const keys = (drawnOf(state)?.items ?? []).map((i) => keyOf(i.item));
  const at = keys.indexOf(key);
  if (at < 0) return state.selected;
  return keys[at + 1] ?? keys[at - 1] ?? null;
}

/** What `event` makes of `state`, and the backend calls that follow. An event `state` does not wait for returns it as it is. */
export function step(state: State, event: LifeEvent): Step {
  switch (event.type) {
    case "read":
      return read(state, event.id, event.filters);

    case "case-changed": {
      const filters = filtersOf(state);
      return filters === null ? same(state) : read(state, event.id, filters);
    }

    case "leave":
      return { state: IDLE, commands: stops(state) };

    case "page": {
      const life = state.life;
      if (life.phase !== "reading" || life.run.id !== event.id) return same(state);
      const run: Run = { ...life.run, items: event.listing.items, truncated: event.listing.truncated };
      const before = life.held?.items ?? [];
      return same({ ...state, life: { phase: "shown", run }, selected: reselect(state.selected, before, run.items) });
    }

    case "read-failed": {
      const life = state.life;
      if (life.phase !== "reading" || life.run.id !== event.id) return same(state);
      if (event.reason === null) {
        return same({ ...state, life: life.held === null ? { phase: "idle" } : { phase: "stopped", run: life.held } });
      }
      return same({ ...state, life: { phase: "refused", run: { ...life.run, error: event.reason } } });
    }

    case "select":
      if (drawnItem(state, event.key) === null) return same(state);
      return same({
        ...state, selected: event.key, editing: state.editing !== null && keyOf(state.editing) !== event.key ? null : state.editing,
      });

    case "move": {
      const keys = (drawnOf(state)?.items ?? []).map((i) => keyOf(i.item));
      if (keys.length === 0) return same(state);
      const at = state.selected === null ? -1 : keys.indexOf(state.selected);
      const to = keys[Math.max(0, Math.min(keys.length - 1, at + event.delta))];
      return to === state.selected ? same(state) : step(state, { type: "select", key: to });
    }

    case "decide": {
      if (!(event.accept ? acceptLive(state, event.key) : actionsLive(state, event.key))) return same(state);
      const item = drawnItem(state, event.key)!.item;
      const deciding: Decision = { item, accept: event.accept, edited: event.edited, edit: event.edit };
      return {
        state: { ...state, deciding, refusal: state.refusal?.key === event.key ? null : state.refusal },
        commands: [{ do: "decide", item, accept: event.accept, edited: event.edited }],
      };
    }

    case "edit-proposal": {
      const it = drawnItem(state, event.key);
      if (it === null || it.item.kind !== "proposal" || !acceptLive(state, event.key)) return same(state);
      return same({ ...state, editing: it.item });
    }

    case "close-editor":
      return state.editing === null ? same(state) : same({ ...state, editing: null });

    case "decided": {
      const d = state.deciding;
      if (d === null || keyOf(d.item) !== event.key) return same(state);
      const opens = d.accept && d.edit && (d.item.kind === "entry" || d.item.kind === "record");
      const closes = state.editing !== null && keyOf(state.editing) === event.key;
      return same({
        ...state,
        deciding: null,
        selected: state.selected === event.key ? nextAfter(state, event.key) : state.selected,
        editing: opens ? d.item : closes ? null : state.editing,
      });
    }

    case "decide-failed": {
      const d = state.deciding;
      if (d === null || keyOf(d.item) !== event.key) return same(state);
      const settled: State = { ...state, deciding: null };
      if (event.reason === null) return same(settled);
      const refused: State = { ...settled, refusal: { key: event.key, text: event.reason } };
      const filters = filtersOf(refused);
      return filters === null ? same(refused) : read(refused, event.id, filters);
    }
  }
}
