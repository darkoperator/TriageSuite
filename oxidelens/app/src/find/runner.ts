// Runs a Find tab's lifecycle (`lifecycle.ts`) against the backend: it holds the machine's state, hands it every event,
// and makes the calls the machine asks for, whose endings go back in as events. It decides nothing itself: whether an
// answer is still wanted is the machine's call, so a late one is dropped there, in one place. The tab reads the state
// with `useSyncExternalStore`, as a grid reads its store.
import { findRun, newQueryId, onFindProgress, queryCancel, zoneToUtc } from "../api";
import { isStale, messageOf } from "../records/outcomes";
import { IDLE, step, type Command, type Life, type LifeEvent } from "./lifecycle";

export class FindRunner {
  private life: Life = IDLE;
  private readonly listeners = new Set<() => void>();
  /** The backend calls in flight, by query id, each with the run it belongs to: what a stop of that run cancels. */
  private readonly calls = new Map<string, string>();
  /** Settles once the progress listener is in place: a find is sent after it, so its first relation is never missed. */
  private listening: Promise<unknown> = Promise.resolve();
  private onError: (e: unknown) => void = () => {};

  /** `slot` is the tab's find slot: a newer find on it supersedes the older one in the engine too. */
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

  /** Listens for progress while the tab is mounted. The returned function stops listening and whatever still runs. */
  attach = (): (() => void) => {
    let live = true;
    let stop: (() => void) | null = null;
    this.listening = onFindProgress((progress) => this.send({ type: "progress", progress })).then((s) => (live ? (stop = s) : s()));
    return () => {
      live = false;
      stop?.();
      this.send({ type: "leave" });
    };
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
      case "convert": {
        const id = newQueryId();
        this.calls.set(id, c.run);
        this.settle(c.run, id, zoneToUtc(c.text, c.zone, c.end, `${this.slot}:time`, id), (utc) => ({ type: "converted", id: c.run, utc }));
        return;
      }
      case "find":
        // The find's query id is its run's: progress events carry it.
        this.calls.set(c.run, c.run);
        this.listening.then(
          () => {
            if (!this.calls.has(c.run)) return; // stopped before the listener was in place: it is never sent
            this.settle(c.run, c.run, findRun(c.request, c.zone, this.slot, c.run), (result) => ({ type: "answer", id: c.run, result }));
          },
          (e: unknown) => this.refuse(c.run, c.run, e),
        );
        return;
      case "break-down": {
        // A slot of its own (a relation's name is not slot text): it supersedes neither the find nor another break down.
        const { run, id, relation } = c;
        this.calls.set(id, run);
        const refused = (e: unknown) => {
          this.calls.delete(id);
          this.send({ type: "break-refused", run, relation, reason: isStale(e) ? null : messageOf(e) });
        };
        this.listening.then(() => {
          if (!this.calls.has(id)) return;
          findRun(c.request, c.zone, `${this.slot}:break:${id}`, id).then((result) => {
            this.calls.delete(id);
            this.send({ type: "broken-down", run, relation, result });
          }, refused);
        }, refused);
        return;
      }
    }
  }

  /** Hands the ending of call `id` of `run` to the machine: its answer as `event` makes it, or its refusal. */
  private settle<T>(run: string, id: string, call: Promise<T>, event: (value: T) => LifeEvent): void {
    call.then(
      (value) => {
        this.calls.delete(id);
        this.send(event(value));
      },
      (e: unknown) => this.refuse(run, id, e),
    );
  }

  private refuse(run: string, id: string, e: unknown): void {
    this.calls.delete(id);
    this.send({ type: "refused", id: run, reason: isStale(e) ? null : messageOf(e) });
  }
}
