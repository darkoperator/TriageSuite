// Runs the Review tab's lifecycle (`lifecycle.ts`) against the backend, as `stack/runner.ts` runs a Stack tab's: it holds
// the machine's state, hands it every event, and makes the calls the machine asks for, whose endings go back in as
// events. It decides nothing itself: whether a page is still wanted, or a decision may run, is the machine's call, in
// one place. Beside it, the queue's counts per kind, for the tab's title and the kind filter.
import { useEffect, useState, useSyncExternalStore } from "react";
import { newQueryId, queryCancel, reviewAccept, reviewCounts, reviewQueue, reviewReject } from "../api";
import type { ReviewCounts } from "../contract/generated/ReviewCounts";
import { isStale, messageOf, reportFailure } from "../records/outcomes";
import { useCaseRead } from "../records/useCaseRead";
import { IDLE, keyOf, step, type Command, type LifeEvent, type State } from "./lifecycle";

/**
 * The `case-changed` kinds that can move the queue (ruling R10-1): a decision names `review`; the window's other writes
 * do not, so an analyst's write of an entry's status, a record or a mark reaches the queue through `entries`, `records`
 * and `marks`. `display_zone` moves every item's `at_shown`.
 */
export const REVIEW_KINDS: readonly string[] = ["review", "entries", "records", "marks", "display_zone"];
export const movesQueue = (kinds: readonly string[]): boolean => kinds.some((k) => REVIEW_KINDS.includes(k));

export class ReviewRunner {
  private state: State = IDLE;
  private readonly listeners = new Set<() => void>();
  /** The backend reads in flight, by query id, each with the read it belongs to: what a stop of that read cancels. */
  private readonly calls = new Map<string, string>();
  private onError: (e: unknown) => void = () => {};

  /** `slot` is the tab's queue slot: a newer read on it supersedes the older one in the engine too. */
  constructor(private readonly slot: string) {}

  setErrorHandler(onError: (e: unknown) => void): void {
    this.onError = onError;
  }

  subscribe = (l: () => void): (() => void) => {
    this.listeners.add(l);
    return () => {
      this.listeners.delete(l);
    };
  };

  current = (): State => this.state;

  /** The one way the state moves: the machine's step for `event`, then the calls it asks for. */
  send = (event: LifeEvent): void => {
    const { state, commands } = step(this.state, event);
    if (state !== this.state) {
      this.state = state;
      for (const l of [...this.listeners]) l();
    }
    for (const c of commands) this.perform(c);
  };

  private perform(c: Command): void {
    switch (c.do) {
      case "stop": {
        const ids = [...this.calls].filter(([, run]) => run === c.run).map(([id]) => id);
        for (const id of ids) this.calls.delete(id);
        if (ids.length === 0) return;
        void queryCancel(ids).catch((e: unknown) => {
          if (!isStale(e)) this.onError(e);
        });
        return;
      }
      case "read": {
        const id = newQueryId();
        this.calls.set(id, c.run);
        reviewQueue(c.filters.kind, c.filters.agent, c.limit, 0, this.slot, id).then(
          (listing) => {
            this.calls.delete(id);
            this.send({ type: "page", id: c.run, listing });
          },
          (e: unknown) => {
            this.calls.delete(id);
            this.send({ type: "read-failed", id: c.run, reason: isStale(e) ? null : messageOf(e) });
          },
        );
        return;
      }
      case "decide": {
        const key = keyOf(c.item);
        (c.accept ? reviewAccept(c.item, c.edited) : reviewReject(c.item)).then(
          () => this.send({ type: "decided", key }),
          (e: unknown) => this.send({ type: "decide-failed", key, reason: isStale(e) ? null : messageOf(e), id: newQueryId() }),
        );
        return;
      }
    }
  }
}

/** The tab's machine: its state, and `send`. The runner lives as long as the tab; leaving stops what it reads. */
export function useReviewQueue(slot: string, onError: (e: unknown) => void): { state: State; send: (e: LifeEvent) => void } {
  const [runner] = useState(() => new ReviewRunner(slot));
  const state = useSyncExternalStore(runner.subscribe, runner.current);
  useEffect(() => {
    runner.setErrorHandler(onError);
  }, [runner, onError]);
  useEffect(() => () => runner.send({ type: "leave" }), [runner]);
  return { state, send: runner.send };
}

/**
 * The queue's counts per kind for case `caseId`, read again at each `generation` (it rises on a change that moves the
 * queue); the last counts stay up meanwhile. Null until the first answer, and after a failed read.
 */
export function useReviewCounts(caseId: string, generation: number, slot: string, onError: (e: unknown) => void): ReviewCounts | null {
  const read = useCaseRead<ReviewCounts>(`review-counts:${caseId}`, generation, (next) => reviewCounts(slot, next()), onError);
  useEffect(() => {
    if (read?.error !== undefined) reportFailure(read.error, onError);
  }, [read, onError]);
  return read?.value ?? null;
}
