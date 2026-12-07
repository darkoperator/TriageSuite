// The Review tab's lifecycle as data: `step` is pure, so the orders of events a screen test can only sample are swept
// here. `Review.test.tsx` proves the tab sends these events and draws these states.
import { describe, expect, it } from "vitest";
import type { ReviewItem } from "../contract/generated/ReviewItem";
import type { ReviewKind } from "../contract/generated/ReviewKind";
import {
  acceptLive, actionsLive, drawnIsCurrent, drawnOf, IDLE, keyOf, PAGE, step, type Command, type Filters, type LifeEvent, type State,
} from "./lifecycle";

const ALL: Filters = { kind: null, agent: null };
const item = (kind: ReviewKind, id: string, state = kind === "batch" || kind === "proposal" ? "open" : "unreviewed"): ReviewItem => ({
  item: { kind, id }, agent: "agent:claude", at: "2026-01-10T12:00:00.000000Z", at_shown: "2026-01-10 12:00:00", title: `${kind} ${id}`,
  reason: null, state, links_on_accept: [], links_more: 0,
});
const E2 = item("entry", "E-2");
const I1 = item("record", "I-1");
const B1 = item("batch", "1");
const P1 = item("proposal", "1");
const listing = (...items: ReviewItem[]) => ({ items, truncated: false });

/** The state after `events`, and the commands the last of them gave. */
function after(events: LifeEvent[], from: State = IDLE): { state: State; commands: Command[] } {
  let s: { state: State; commands: Command[] } = { state: from, commands: [] };
  for (const e of events) s = step(s.state, e);
  return s;
}

const readA: LifeEvent = { type: "read", id: "A", filters: ALL };
const pageA: LifeEvent = { type: "page", id: "A", listing: listing(E2, I1, B1, P1) };
const shownKeys = (s: State) => drawnOf(s)?.items.map((i) => keyOf(i.item)) ?? null;

describe("review lifecycle", () => {
  it("reads_the_queue_and_selects_the_first_item", () => {
    const s = after([readA]);
    expect(s.commands).toEqual([{ do: "read", run: "A", filters: ALL, limit: PAGE }]);
    expect(drawnOf(s.state)).toBeNull();
    const done = after([pageA], s.state);
    expect(shownKeys(done.state)).toEqual(["entry:E-2", "record:I-1", "batch:1", "proposal:1"]);
    expect(done.state.selected).toBe("entry:E-2");
    expect(drawnIsCurrent(done.state)).toBe(true);
    expect(actionsLive(done.state, "entry:E-2")).toBe(true);
  });

  it("a_late_page_of_another_read_is_not_taken", () => {
    const s = after([readA, { type: "read", id: "B", filters: { kind: "proposal", agent: null } }]);
    expect(s.commands).toEqual([{ do: "stop", run: "A" }, { do: "read", run: "B", filters: { kind: "proposal", agent: null }, limit: PAGE }]);
    expect(step(s.state, pageA).state).toBe(s.state);
    expect(step(s.state, { type: "read-failed", id: "A", reason: "boom" }).state).toBe(s.state);
  });

  it("a_case_change_holds_the_lines_and_turns_actions_off_until_the_fresh_page", () => {
    let s = after([readA, pageA, { type: "case-changed", id: "A2" }]);
    expect(s.commands).toEqual([{ do: "read", run: "A2", filters: ALL, limit: PAGE }]);
    // The lines from before the change stay drawn, and nothing can be decided over them (step 4 rule I1).
    expect(shownKeys(s.state)).toEqual(["entry:E-2", "record:I-1", "batch:1", "proposal:1"]);
    expect(drawnIsCurrent(s.state)).toBe(false);
    expect(actionsLive(s.state, "entry:E-2")).toBe(false);
    expect(step(s.state, { type: "decide", key: "entry:E-2", accept: true, edit: false, edited: null }).commands).toEqual([]);
    s = after([{ type: "page", id: "A2", listing: listing(E2, I1, B1, P1) }], s.state);
    expect(drawnIsCurrent(s.state)).toBe(true);
    expect(actionsLive(s.state, "entry:E-2")).toBe(true);
  });

  it("the_selection_is_kept_by_ref_across_a_reread", () => {
    let s = after([readA, pageA, { type: "select", key: "batch:1" }, { type: "case-changed", id: "A2" }]);
    // The batch moved to the front: it stays selected, by its ref, not by its place.
    s = after([{ type: "page", id: "A2", listing: listing(B1, P1, E2) }], s.state);
    expect(s.state.selected).toBe("batch:1");
    // Gone: the item now in its place is selected, else the last.
    s = after([{ type: "case-changed", id: "A3" }, { type: "page", id: "A3", listing: listing(P1, E2) }], s.state);
    expect(s.state.selected).toBe("proposal:1");
    s = after([{ type: "select", key: "entry:E-2" }, { type: "case-changed", id: "A4" }, { type: "page", id: "A4", listing: listing(P1) }], s.state);
    expect(s.state.selected).toBe("proposal:1");
    s = after([{ type: "case-changed", id: "A5" }, { type: "page", id: "A5", listing: listing() }], s.state);
    expect(s.state.selected).toBeNull();
  });

  it("a_decision_runs_once_and_selects_the_next_item", () => {
    let s = after([readA, pageA, { type: "decide", key: "entry:E-2", accept: true, edit: false, edited: null }]);
    expect(s.commands).toEqual([{ do: "decide", item: E2.item, accept: true, edited: null }]);
    // While it runs nothing else is decided.
    expect(actionsLive(s.state, "record:I-1")).toBe(false);
    expect(step(s.state, { type: "decide", key: "record:I-1", accept: false, edit: false, edited: null }).commands).toEqual([]);
    s = after([{ type: "decided", key: "entry:E-2" }], s.state);
    expect(s.state.selected).toBe("record:I-1");
    expect(s.state.deciding).toBeNull();
    // The last item decided: the one before it is selected.
    s = after([{ type: "select", key: "proposal:1" }, { type: "decide", key: "proposal:1", accept: false, edit: false, edited: null }], s.state);
    expect(s.commands).toEqual([{ do: "decide", item: P1.item, accept: false, edited: null }]);
    s = after([{ type: "decided", key: "proposal:1" }], s.state);
    expect(s.state.selected).toBe("batch:1");
  });

  it("accept_and_edit_opens_the_editor_of_an_entry_once_accepted", () => {
    let s = after([readA, pageA, { type: "decide", key: "entry:E-2", accept: true, edit: true, edited: null }]);
    expect(s.state.editing).toBeNull();
    s = after([{ type: "decided", key: "entry:E-2" }], s.state);
    expect(s.state.editing).toEqual(E2.item);
    // A refused accept opens nothing.
    s = after([{ type: "select", key: "record:I-1" }, { type: "decide", key: "record:I-1", accept: true, edit: true, edited: null }], s.state);
    s = after([{ type: "decide-failed", key: "record:I-1", reason: "no", id: "R" }], s.state);
    expect(s.state.editing).toBeNull();
  });

  it("a_proposal_is_edited_before_it_is_accepted", () => {
    let s = after([readA, pageA, { type: "select", key: "proposal:1" }, { type: "edit-proposal", key: "proposal:1" }]);
    expect(s.commands).toEqual([]);
    expect(s.state.editing).toEqual(P1.item);
    s = after([{ type: "decide", key: "proposal:1", accept: true, edit: false, edited: { title: "mine" } }], s.state);
    expect(s.commands).toEqual([{ do: "decide", item: P1.item, accept: true, edited: { title: "mine" } }]);
    s = after([{ type: "decided", key: "proposal:1" }], s.state);
    expect(s.state.editing).toBeNull();
    // E on an entry is not a proposal's editor.
    expect(after([{ type: "select", key: "entry:E-2" }, { type: "edit-proposal", key: "entry:E-2" }], s.state).state.editing).toBeNull();
  });

  it("a_refusal_stays_under_its_item_and_the_queue_is_read_again", () => {
    let s = after([readA, pageA, { type: "decide", key: "entry:E-2", accept: true, edit: false, edited: null }]);
    s = after([{ type: "decide-failed", key: "entry:E-2", reason: "E-2 needs a time before it can be reviewed", id: "R1" }], s.state);
    expect(s.state.refusal).toEqual({ key: "entry:E-2", text: "E-2 needs a time before it can be reviewed" });
    expect(s.state.selected).toBe("entry:E-2");
    // A refused accept can still have changed the item (a proposal found stale is stored so): read again.
    expect(s.commands).toEqual([{ do: "read", run: "R1", filters: ALL, limit: PAGE }]);
    s = after([{ type: "page", id: "R1", listing: listing(E2, I1) }], s.state);
    expect(s.state.refusal).toEqual({ key: "entry:E-2", text: "E-2 needs a time before it can be reviewed" });
    // Deciding it again clears it.
    s = after([{ type: "decide", key: "entry:E-2", accept: false, edit: false, edited: null }], s.state);
    expect(s.state.refusal).toBeNull();
    // A decision stopped without words says nothing and reads nothing.
    s = after([{ type: "decide-failed", key: "entry:E-2", reason: null, id: "R2" }], s.state);
    expect(s.state.refusal).toBeNull();
    expect(s.commands).toEqual([]);
  });

  it("a_stale_proposal_can_only_be_rejected", () => {
    const stale = item("proposal", "1", "stale");
    const s = after([readA, { type: "page", id: "A", listing: listing(stale) }]);
    expect(actionsLive(s.state, "proposal:1")).toBe(true);
    expect(acceptLive(s.state, "proposal:1")).toBe(false);
    expect(step(s.state, { type: "decide", key: "proposal:1", accept: true, edit: false, edited: null }).commands).toEqual([]);
    expect(step(s.state, { type: "edit-proposal", key: "proposal:1" }).state.editing).toBeNull();
    expect(step(s.state, { type: "decide", key: "proposal:1", accept: false, edit: false, edited: null }).commands).toHaveLength(1);
  });

  it("a_filter_change_drops_what_is_drawn_and_a_refresh_holds_it", () => {
    const s = after([readA, pageA]);
    const filtered = after([{ type: "read", id: "B", filters: { kind: "batch", agent: null } }], s.state);
    expect(drawnOf(filtered.state)).toBeNull();
    const refresh = after([{ type: "read", id: "C", filters: ALL }], s.state);
    expect(shownKeys(refresh.state)).toHaveLength(4);
    expect(drawnIsCurrent(refresh.state)).toBe(false);
  });

  it("a_read_refused_in_words_draws_nothing_and_a_stopped_one_keeps_its_lines_not_current", () => {
    const refused = after([readA, pageA, { type: "case-changed", id: "B" }, { type: "read-failed", id: "B", reason: "boom" }]);
    expect(refused.state.life.phase).toBe("refused");
    expect(drawnOf(refused.state)).toBeNull();
    const stopped = after([readA, pageA, { type: "case-changed", id: "B" }, { type: "read-failed", id: "B", reason: null }]);
    expect(shownKeys(stopped.state)).toHaveLength(4);
    expect(drawnIsCurrent(stopped.state)).toBe(false);
  });

  it("a_change_before_any_read_reads_nothing_and_leave_stops", () => {
    expect(after([{ type: "case-changed", id: "X" }]).commands).toEqual([]);
    expect(after([readA, { type: "leave" }]).commands).toEqual([{ do: "stop", run: "A" }]);
  });

  it("arrow_steps_move_the_selection_within_the_drawn_list", () => {
    let s = after([readA, pageA, { type: "move", delta: 1 }]);
    expect(s.state.selected).toBe("record:I-1");
    s = after([{ type: "move", delta: -1 }, { type: "move", delta: -1 }], s.state);
    expect(s.state.selected).toBe("entry:E-2");
    s = after([{ type: "select", key: "proposal:1" }, { type: "move", delta: 1 }], s.state);
    expect(s.state.selected).toBe("proposal:1");
  });
});
