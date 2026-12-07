// DEV AND TEST ONLY: the mock backend's review queue (rulings S6–S8), for `backend.ts` to answer the review commands
// from. It replays the engine's recording of `oxl_fixtures::agent_case` (`review_queue.json`, written by
// `record_fixtures`): the queue, each proposal, each batch's rows, and each item accepted and rejected, with the engine's
// refusal of deciding it again (ruling R2-2: the mock replays recordings, it does not reimplement the engine).
//
// What it does NOT do: it holds no rule. A decision answers what the engine answered when that item was decided in a
// case where every item was decided the same way, in the queue's order, whatever was decided here before it (the
// engine would find a proposal stale after its target changed; the mock does not). Accept and edit answers the engine's
// recording of accepting that item with the analyst's recorded values (`edited`): its refusal for an item that takes
// no values (anything but an edit's proposal), or its decision. The values sent here (JSON text, which the app bounds
// and parses) are not compared with the recorded ones nor checked: the answer is the engine's to the recorded values.
// The queue's entries and records are the agent's case's, not the mock's own case record (`records.ts`); a batch's
// rows are rows of the recorded relations, the ones the engine marked.
import type { Listing } from "../contract/generated/Listing";
import type { Proposal } from "../contract/generated/Proposal";
import type { ReviewCounts } from "../contract/generated/ReviewCounts";
import type { ReviewItem } from "../contract/generated/ReviewItem";
import type { ReviewKind } from "../contract/generated/ReviewKind";
import type { ReviewRef } from "../contract/generated/ReviewRef";
import * as fx from "../test/fixtures";

type Fail = (code: "not_found", message: string) => never;

/** One case's review queue: the recording, and what was decided here. */
export interface MockReview {
  recorded: fx.RecordedReview;
  /** Each proposal as it now reads, by id. */
  proposals: Map<number, Proposal>;
  /** Each batch's rows the agent still marks, as rows of the recorded relations, by batch id. */
  batchRows: Map<number, fx.RecordedRowRef[]>;
  /** The engine's decision of each item decided here, by `keyOf` its item. */
  decided: Map<string, fx.RecordedDecision>;
}

const keyOf = (item: ReviewRef) => `${item.kind}:${item.id}`;

/** The agent's case's queue as recorded, nothing decided. */
export function seedReview(): MockReview {
  const recorded = fx.reviewQueue();
  return {
    recorded,
    proposals: new Map(recorded.proposals.map((p) => [p.id, p])),
    batchRows: new Map(recorded.batches.map((b) => [b.id, b.rows])),
    decided: new Map(),
  };
}

/** The recorded items not yet decided here, in the recorded (oldest first) order. */
const waiting = (r: MockReview) => r.recorded.queue.items.filter((i) => !r.decided.has(keyOf(i.item)));

/** A page of the waiting items, only those of `kind` and those `agent` made (by name or by label) when given. */
export function reviewQueue(
  r: MockReview, kind: ReviewKind | null, agent: string | null, limit: number, offset: number,
): Listing<ReviewItem> {
  const listed = waiting(r).filter(
    (i) => (kind === null || i.item.kind === kind) && (agent === null || i.agent === agent || i.agent === `agent:${agent}`),
  );
  return { items: listed.slice(offset, offset + limit), truncated: listed.length > offset + limit };
}

export function reviewCounts(r: MockReview): ReviewCounts {
  const items = waiting(r);
  const of = (kind: ReviewKind) => items.filter((i) => i.item.kind === kind).length;
  return { entries: of("entry"), records: of("record"), batches: of("batch"), proposals: of("proposal"), total: items.length };
}

/**
 * Accept (or reject) `item`: the engine's recorded answer, with its proposal and its batch's rows as they read after
 * it. With `edited` (Accept and edit's values), the engine's recorded answer to accepting it with the analyst's values:
 * its refusal (an entry, a record or a batch is refused before its state is looked at; a proposal that takes no values
 * once it is found open), or that decision. An item decided here before is refused as the engine refused deciding it
 * again; one the recording does not hold is `not_found`, saying so.
 */
export function reviewDecide(r: MockReview, item: ReviewRef, accept: boolean, edited: string | null, fail: Fail): ReviewItem {
  const key = keyOf(item);
  const withValues =
    edited === null
      ? null
      : (r.recorded.edited.items.find((e) => keyOf(e.item) === key) ??
        fail("not_found", `the recorded review queue has no ${item.kind} ${item.id} accepted with edited values`));
  const refuse = (refusal: fx.RecordedError): never => {
    throw { code: refusal.code, message: refusal.message };
  };
  if (withValues?.refusal && item.kind !== "proposal") refuse(withValues.refusal);
  const before = r.decided.get(key);
  if (before) refuse(before.again[accept ? "accept" : "reject"]);
  if (withValues?.refusal) refuse(withValues.refusal);
  const decision =
    withValues?.decision ??
    (accept ? r.recorded.accepted : r.recorded.rejected).find((d) => keyOf(d.item) === key) ??
    fail("not_found", `the recorded review queue has no ${item.kind} ${item.id}`);
  r.decided.set(key, decision);
  if (decision.proposal !== null) r.proposals.set(decision.proposal.id, decision.proposal);
  if (decision.batch_rows !== null) r.batchRows.set(Number(item.id), decision.batch_rows);
  return decision.answer;
}

export function proposalShow(r: MockReview, id: number, fail: Fail): Proposal {
  return r.proposals.get(id) ?? fail("not_found", `the recorded review queue has no proposal ${id}`);
}

/** The mock's ids of the rows batch `id` still marks, ascending as the engine lists them; `rowId` names a recorded row. */
export function batchRowIds(r: MockReview, id: number, rowId: (row: fx.RecordedRowRef) => number, fail: Fail): number[] {
  const rows = r.batchRows.get(id) ?? fail("not_found", `the recorded review queue has no batch ${id}`);
  return rows.map(rowId).sort((a, b) => a - b);
}

/** A page of `batchRowIds`. */
export function batchRows(
  r: MockReview, id: number, limit: number, offset: number, rowId: (row: fx.RecordedRowRef) => number, fail: Fail,
): Listing<number> {
  const ids = batchRowIds(r, id, rowId, fail);
  return { items: ids.slice(offset, offset + limit), truncated: ids.length > offset + limit };
}
