// Runs a Stack tab's lifecycle (`lifecycle.ts`) against the backend, as `sql/runner.ts` runs a SQL tab's: it holds the
// machine's state, hands it every event, and makes the calls the machine asks for, whose endings go back in as events.
// It decides nothing itself: whether a page is still wanted is the machine's call, so a late one is dropped there, in
// one place. The tab reads the state with `useSyncExternalStore`.
import { newQueryId, queryCancel, stack } from "../api";
import { isStale, messageOf } from "../records/outcomes";
import { IDLE, step, type Command, type Life, type LifeEvent } from "./lifecycle";

export class StackRunner {
  private life: Life = IDLE;
  private readonly listeners = new Set<() => void>();
  /** The backend calls in flight, by query id, each with the stack it belongs to: what a stop of that stack cancels. */
  private readonly calls = new Map<string, string>();
  private onError: (e: unknown) => void = () => {};

  /** `slot` is the tab's stack slot: a newer page on it supersedes the older one in the engine too. */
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

  current = (): Life => this.life;

  /** The one way the state moves: the machine's step for `event`, then the calls it asks for. */
  send = (event: LifeEvent): void => {
    const { life, commands } = step(this.life, event);
    if (life !== this.life) {
      this.life = life;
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
      case "page": {
        const id = newQueryId();
        this.calls.set(id, c.run);
        const { state, by, order } = c.request;
        stack(state, by, order, c.limit, c.offset, c.zone, this.slot, id).then(
          (answer) => {
            this.calls.delete(id);
            this.send({ type: "page", id: c.run, offset: c.offset, stack: answer });
          },
          (e: unknown) => {
            this.calls.delete(id);
            this.send({ type: "refused", id: c.run, reason: isStale(e) ? null : messageOf(e) });
          },
        );
        return;
      }
    }
  }
}
