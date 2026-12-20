// IOC sightings (D21, ruling S5): where an IOC's value occurs in the loaded data, as the engine's exact,
// case-insensitive Find everywhere counts it (`ioc_sightings`). Computed when asked, never stored: an IOC's own
// *Find sightings*, or *Sweep all*, which runs them one IOC at a time on the one `sightings` slot with its progress
// shown and *Cancel* stopping it. What they found lives here, in the front end, until a `case-changed` that can change a
// sighting (a load, a record's value, the display zone: any kind but those in `KEEPS_SIGHTINGS`), when it is dropped and
// a sweep still running is stopped. A mark, a tag, a note, an entry or a saved view changes no sighting, so the sweep
// runs on through it. A sweep starts from nothing, so whatever it shows after a Cancel is
// what that sweep found, and the IOCs it did not reach are blank; a read that is stopped leaves its IOC as it was.
//
// Sightings are labelled as sightings and shown beside the entries' first and last seen, never copied into them;
// *Show hits* opens the merged tab of the find. A value the engine will not search (over 1,000 characters) says why.
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { iocSightings, newQueryId, queryCancel, recordsList, SIGHTINGS_SLOT } from "../api";
import { MAX_LIMIT } from "../contract/generated/limits";
import type { IocRecord } from "../contract/generated/IocRecord";
import type { MergedSource } from "../contract/generated/MergedSource";
import type { Sightings } from "../contract/generated/Sightings";
import { clipLabel, hash } from "../grid/chips";
import { stableKey } from "../grid/useGridData";
import { useShell } from "../shell/context";
import { displaySafe } from "../text";
import { isStale, messageOf } from "./outcomes";
import { fmt } from "./RecordSheet";

export type Sighting = { state: "reading"; prev?: Sighting } | { state: "found"; sightings: Sightings } | { state: "refused"; reason: string };

export interface SightingsStore {
  /** What has been found per IOC id since the last `case-changed`. */
  results: ReadonlyMap<number, Sighting>;
  /** A running sweep: how many IOCs are done of how many (`null` while they are being listed). */
  sweep: { done: number; total: number | null } | null;
  /** Reads one IOC's sightings (not while a sweep runs). */
  find(id: number): void;
  sweepAll(): void;
  cancel(): void;
}

const EMPTY: ReadonlyMap<number, Sighting> = new Map();
/** How many IOCs a sweep lists at once. */
const LIST = MAX_LIMIT;

/**
 * The `case-changed` kinds no sighting depends on: a sighting is a find of an IOC's value in the loaded data, shown in
 * the display zone, so only a change to the sources, the records or the zone (or a kind not listed here) can move it.
 */
const KEEPS_SIGHTINGS: ReadonlySet<string> = new Set(["marks", "tags", "notes", "entries", "views", "notebook"]);

/**
 * Which sightings the shell's latest `change` leaves standing: the epoch rises with each change that can move one.
 * `change.kinds` holds the kinds of every event since the last render (the shell merges a batch), so a load followed
 * by a mark before React draws still counts as a load.
 */
function useSightingsEpoch(change: { generation: number; kinds: string[] }): number {
  const [seen, setSeen] = useState({ generation: change.generation, epoch: 0 });
  if (seen.generation === change.generation) return seen.epoch;
  const epoch = change.kinds.every((k) => KEEPS_SIGHTINGS.has(k)) ? seen.epoch : seen.epoch + 1;
  setSeen({ generation: change.generation, epoch });
  return epoch;
}

/** The sightings of the IOCs sheet, for the case's latest `change`. */
export function useSightings(change: { generation: number; kinds: string[] }, report: (e: unknown) => void): SightingsStore {
  // Below, `generation` is that epoch: what was found, and a running sweep, last until it moves.
  const generation = useSightingsEpoch(change);
  const [held, setHeld] = useState<{ generation: number; results: Map<number, Sighting> }>({ generation, results: new Map() });
  const [sweep, setSweep] = useState<{ generation: number; done: number; total: number | null } | null>(null);
  // One run at a time (a find or a sweep): `run` rises when one starts or is stopped, and an answer is kept only for
  // the run and the generation it was asked in. `inFlight` is the query id the run is waiting for.
  const run = useRef(0);
  const inFlight = useRef<string | null>(null);
  const gen = useRef(generation);
  const reportRef = useRef(report);
  useEffect(() => {
    reportRef.current = report;
  });

  const stop = useCallback(() => {
    run.current += 1;
    const id = inFlight.current;
    inFlight.current = null;
    if (id !== null) {
      void queryCancel([id]).catch((e: unknown) => {
        if (!isStale(e)) reportRef.current(e);
      });
    }
    setSweep(null);
    // What was being read is no longer: its IOC goes back to what it showed before the read.
    setHeld((h) => {
      const results = new Map<number, Sighting>();
      for (const [id, s] of h.results) {
        const kept = s.state === "reading" ? s.prev : s;
        if (kept !== undefined) results.set(id, kept);
      }
      return { ...h, results };
    });
  }, []);

  // The case changed: what was found goes, and a sweep still running stops.
  useEffect(() => {
    if (gen.current === generation) return;
    gen.current = generation;
    stop();
    setHeld({ generation, results: new Map() });
  }, [generation, stop]);
  useEffect(() => () => stop(), [stop]);

  const put = useCallback((mine: number, at: number, id: number, s: Sighting | null) => {
    if (mine !== run.current || at !== gen.current) return;
    setHeld((h) => {
      if (h.generation !== at) return h;
      const results = new Map(h.results);
      const before = results.get(id);
      const prev = before?.state === "reading" ? before.prev : before;
      if (s === null) {
        if (prev === undefined) results.delete(id);
        else results.set(id, prev);
      } else results.set(id, s.state === "reading" ? { state: "reading", prev } : s);
      return { generation: at, results };
    });
  }, []);

  /** One IOC's sightings in run `mine`; false when the run is over (stopped, superseded, or the case changed). */
  const readOne = useCallback(
    async (mine: number, at: number, id: number): Promise<boolean> => {
      put(mine, at, id, { state: "reading" });
      const q = newQueryId();
      inFlight.current = q;
      try {
        const sightings = await iocSightings(id, SIGHTINGS_SLOT, q);
        put(mine, at, id, { state: "found", sightings });
      } catch (e) {
        if (isStale(e)) {
          put(mine, at, id, null);
          return false;
        }
        put(mine, at, id, { state: "refused", reason: messageOf(e) });
      } finally {
        if (inFlight.current === q) inFlight.current = null;
      }
      return mine === run.current && at === gen.current;
    },
    [put],
  );

  const sweeping = useRef(false);
  useEffect(() => {
    sweeping.current = sweep !== null && sweep.generation === generation;
  });
  const find = useCallback(
    (id: number) => {
      if (sweeping.current) return;
      stop();
      void readOne(run.current, gen.current, id);
    },
    [stop, readOne],
  );

  const sweepAll = useCallback(() => {
    stop();
    const mine = run.current;
    const at = gen.current;
    const live = () => mine === run.current && at === gen.current;
    // A sweep starts from nothing: after a Cancel, every count shown is this sweep's.
    setHeld((h) => (h.generation === at ? { generation: at, results: new Map() } : h));
    setSweep({ generation: at, done: 0, total: null });
    void (async () => {
      try {
        // Every live IOC, whatever the sheet shows, listed a page at a time.
        const ids: number[] = [];
        for (let offset = 0; ; offset += LIST) {
          const q = newQueryId();
          inFlight.current = q;
          const page = await recordsList({ kind: "ioc", ioc_type: null, tool: null, text: null }, LIST, offset, "sheet:iocs:sweep", q);
          if (!live()) return;
          ids.push(...page.items.map((r) => r.id));
          if (!page.truncated) break;
        }
        inFlight.current = null;
        setSweep({ generation: at, done: 0, total: ids.length });
        for (const [done, id] of ids.entries()) {
          if (!(await readOne(mine, at, id))) return;
          setSweep({ generation: at, done: done + 1, total: ids.length });
        }
      } catch (e) {
        if (live() && !isStale(e)) reportRef.current(e);
      }
      if (live()) setSweep(null);
    })();
  }, [stop, readOne]);

  const results = held.generation === generation ? held.results : EMPTY;
  const shown = sweep !== null && sweep.generation === generation ? sweep : null;
  const done = shown?.done ?? null;
  const total = shown?.total ?? null;
  return useMemo(
    () => ({ results, sweep: done === null ? null : { done, total }, find, sweepAll, cancel: stop }),
    [results, done, total, find, sweepAll, stop],
  );
}

/** The sheet's Sightings cell. */
export function sightingCell(s: Sighting | undefined): string {
  if (s === undefined) return "";
  if (s.state === "reading") return "…";
  if (s.state === "refused") return "not searched";
  return s.sightings.hits === 0 ? "not found" : fmt(s.sightings.hits);
}

/** The sweep's progress and its *Cancel*, or *Sweep all*. */
export function SweepControl({ store }: { store: SightingsStore }): ReactNode {
  if (store.sweep === null) {
    return (
      <button type="button" onClick={store.sweepAll}>
        Sweep all
      </button>
    );
  }
  const { done, total } = store.sweep;
  return (
    <>
      <span role="status" aria-label="Sweep" className="sweep-progress">
        {total === null ? "Sweeping: listing the IOCs…" : `Sweeping: ${fmt(done)} of ${fmt(total)} IOCs`}
      </span>
      <button type="button" onClick={store.cancel}>
        Cancel sweep
      </button>
    </>
  );
}

/** One IOC's sightings in its editor. */
export function SightingsPanel({ ioc, store }: { ioc: IocRecord; store: SightingsStore }): ReactNode {
  const { openScoped } = useShell();
  const s = store.results.get(ioc.id);
  const showHits = () => {
    const source: MergedSource = { find: { value: ioc.value, mode: "exact", hosts: [], from: null, to: null, relations: [], break_down: [] } };
    openScoped({ id: `hits:${hash(stableKey(source))}`, kind: "merged", relation: null, title: clipLabel(`Hits: ${ioc.value}`), merged: { source } });
  };
  const found = s?.state === "found" ? s.sightings : null;
  return (
    <section className="editor-section" aria-label="Sightings">
      <h3 className="editor-heading">Sightings</h3>
      <p className="form-hint">Where the value occurs in the loaded data now (exact, case ignored); not the entries' first and last seen.</p>
      <button type="button" className="link-button" disabled={store.sweep !== null || s?.state === "reading"} onClick={() => store.find(ioc.id)}>
        Find sightings
      </button>
      {s?.state === "reading" && <p className="form-hint">Searching…</p>}
      {s?.state === "refused" && <p className="form-error">{displaySafe(s.reason)}</p>}
      {found !== null && found.hits === 0 && <p className="form-hint">not found in the loaded data</p>}
      {found !== null && found.hits > 0 && (
        <>
          <dl className="entry-facts">
            <dt>hits</dt>
            <dd>{`${fmt(found.hits)} ${found.hits === 1 ? "hit" : "hits"}`}</dd>
            <dt>datasets</dt>
            <dd>
              <ul className="editor-list">
                {found.relations.map(([relation, n]) => (
                  <li key={relation}>{`${displaySafe(relation)} · ${fmt(n)}`}</li>
                ))}
              </ul>
            </dd>
            <dt>hosts</dt>
            <dd>{found.hosts.length === 0 ? "none" : displaySafe(found.hosts.join(", "))}</dd>
            <dt>first sighting</dt>
            <dd>{found.first === null ? "no UTC time" : displaySafe(found.first_shown ?? found.first)}</dd>
            <dt>last sighting</dt>
            <dd>{found.last === null ? "no UTC time" : displaySafe(found.last_shown ?? found.last)}</dd>
          </dl>
          <button type="button" className="link-button" aria-label="Show hits" onClick={showHits}>
            Show hits →
          </button>
        </>
      )}
    </section>
  );
}
