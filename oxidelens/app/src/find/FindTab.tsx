// Find everywhere (screen 04, left half): one value, every dataset, every host. A Find tab opens from the top bar's
// *Find…* (empty) or from F on a grid cell (that cell's value, exact, searched at once). It is not saved with the tabs.
//
// Inputs: the value, exact / contains / /24, the hosts (all, or some of the case's), and a time range typed in the
// display zone. The range is sent as UTC text the engine converts (`zone_to_utc`, ruling R-13a): the start as the
// instant typed, the end as the last instant of its second, as a date-range chip bounds it.
//
// The find streams (ruling Q8): `find_run` on the tab's slot sends `find-progress` after each relation, drawn only while
// its query id is the find shown, and answers the whole `FindResult` last. A newer find, or *Cancel*, stops the one
// running; the lines that arrived stay, and the footer says how far it got. The engine refuses a value it cannot find
// (an empty one, one too long, a /24 of anything but an IPv4 address) and the screen shows its reason: it judges no
// value itself. Every text from the case goes through `displaySafe`; every time is the engine's `_shown` text.
//
// A write to the case keeps what is drawn: a change that can move the data (a load, a catalog change) or a new display
// zone stops the find in flight, whose later progress and answer are then never drawn, and asks again for the same
// inputs; the lines on screen stay until the fresh answer replaces them (step 3's F6). The preview follows every write.
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { findRowIds, findRun, isCmdError, markSet, mergedPage, newQueryId, onFindProgress, queryCancel, zoneToUtc } from "../api";
import type { FindHit } from "../contract/generated/FindHit";
import type { FindMode } from "../contract/generated/FindMode";
import type { FindProgress } from "../contract/generated/FindProgress";
import type { FindRequest } from "../contract/generated/FindRequest";
import type { FindResult } from "../contract/generated/FindResult";
import { MAX_ACTION_ROWS } from "../contract/generated/limits";
import type { MergedView } from "../contract/generated/MergedView";
import type { Listing } from "../contract/generated/Listing";
import IocForm from "../records/IocForm";
import MarkGlyph from "../records/MarkGlyph";
import { isStale, messageOf, rowRefusals } from "../records/outcomes";
import { useCaseRead } from "../records/useCaseRead";
import { useShell } from "../shell/context";
import { findTitle, type Tab } from "../shell/tabs";
import { displaySafe } from "../text";
import Popover from "../grid/Popover";
import { allHitsTab, hitRowsTab } from "./open";
import "./find.css";

const fmt = (n: number) => n.toLocaleString("en-US");
const plural = (n: number, one: string, many: string) => `${fmt(n)} ${n === 1 ? one : many}`;
/** How many rows of the merged list the tab previews under its actions (screen 04). */
const PREVIEW_ROWS = 8;
/**
 * The `case-changed` kinds that move nothing a find reads: the analyst's own notes on the data. Every other kind (a
 * load, a catalog change, the display zone, whose `_shown` times the find gave) makes the run on screen out of date.
 */
const KEEPS_DATA: ReadonlySet<string> = new Set(["marks", "tags", "notes", "entries", "records", "views", "notebook"]);
const MODES: ReadonlyArray<readonly [FindMode, string]> = [["exact", "exact"], ["contains", "contains"], ["subnet24", "/24"]];

/** What the analyst asked for, as typed (the time range in the display zone). */
interface Inputs {
  value: string;
  mode: FindMode;
  hosts: string[];
  from: string;
  to: string;
}

/** One find as the tab draws it. `request` is null while the time bounds are being converted. */
interface Run {
  queryId: string;
  inputs: Inputs;
  /** The display zone it asked in: its `_shown` times are on that clock. */
  zone: string;
  request: FindRequest | null;
  hits: FindHit[];
  /** The relations searched without a hit, in the order they were. */
  noHit: string[];
  searched: number;
  /** How many relations the find set out to search; null until the engine says. */
  total: number | null;
  /** The engine's whole answer, once it came. */
  result: FindResult | null;
  /** Stopped before any answer (cancelled before it started). */
  stopped: boolean;
  /** The engine's refusal or failure, in words. */
  error: string | null;
}

/** A counter that rises with each `case-changed` that can move the data a find reads (as the Overview's). */
function useDataEpoch(change: { generation: number; kinds: string[] }): number {
  const [seen, setSeen] = useState({ generation: change.generation, epoch: 0 });
  if (seen.generation === change.generation) return seen.epoch;
  const epoch = change.kinds.every((k) => KEEPS_DATA.has(k)) ? seen.epoch : seen.epoch + 1;
  setSeen({ generation: change.generation, epoch });
  return epoch;
}

export default function FindTab({ tab, active }: { tab: Tab; active: boolean }): ReactNode {
  const { summary, change, reportError, openScoped, addHighlight, highlight, renameTab } = useShell();
  const zone = summary.display_zone;
  const slot = `tab:${tab.id}:find`;
  const dataEpoch = useDataEpoch(change);

  // ---- inputs ---------------------------------------------------------------------------------------------------------
  const opened = tab.find?.value ?? "";
  const [value, setValue] = useState(opened);
  const [mode, setMode] = useState<FindMode>("exact");
  const [hosts, setHosts] = useState<string[]>([]);
  const [hostsOpen, setHostsOpen] = useState(false);
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [timeOpen, setTimeOpen] = useState(false);
  const hostsButton = useRef<HTMLButtonElement>(null);
  const timeButton = useRef<HTMLButtonElement>(null);
  const closeHosts = useCallback(() => setHostsOpen(false), []);
  const closeTime = useCallback(() => setTimeOpen(false), []);
  const inputRef = useRef<HTMLInputElement>(null);

  // ---- the run ------------------------------------------------------------------------------------------------------------
  const [run, setRun] = useState<Run | null>(null);
  /** While a fresh run asked for by a change of the case or the zone loads, the run drawn before it (step 3's F6). */
  const [held, setHeld] = useState<Run | null>(null);
  const runRef = useRef(run);
  useEffect(() => {
    runRef.current = run;
  });
  /** What the last action said: a confirmation, or the engine's refusal. A new find clears it. */
  const [action, setAction] = useState<{ note: string | null; error: string | null } | null>(null);

  /** The find on screen: progress and answers for any other id are never drawn. */
  const currentId = useRef<string | null>(null);
  /** The ids of the current run's calls still in flight (its conversions, its find): what a stop cancels. */
  const inflight = useRef(new Set<string>());
  /** Rises with each new run: an action's answer for an earlier one is not drawn. */
  const actionSeq = useRef(0);
  /**
   * A refresh waiting for the summary that carries the change (the new zone): the run it repeats, by id, and its
   * inputs. Any new run and Cancel clear it, so it can never replace a run the analyst started after the change.
   */
  const pendingRefresh = useRef<{ of: string; inputs: Inputs } | null>(null);

  const onProgress = useCallback((p: FindProgress) => {
    if (p.queryId !== currentId.current) return;
    setRun((r) =>
      r && r.queryId === p.queryId && r.result === null
        ? {
            ...r, hits: [...r.hits, ...p.hits], noHit: p.hits.length === 0 ? [...r.noHit, p.relation] : r.noHit, searched: p.searched,
            total: p.total,
          }
        : r,
    );
  }, []);
  // Listening starts before the first find is sent, so its first relation is never missed.
  const listening = useRef<Promise<unknown> | null>(null);
  useEffect(() => {
    let live = true;
    let stop: (() => void) | null = null;
    listening.current = onFindProgress(onProgress).then((s) => (live ? (stop = s) : s()));
    return () => {
      live = false;
      stop?.();
    };
  }, [onProgress]);

  /** Stops what the current run has in flight (its answers are dropped once it is no longer the one shown). */
  const stopRunning = useCallback(() => {
    const ids = [...inflight.current];
    inflight.current.clear();
    if (ids.length === 0) return;
    void queryCancel(ids).catch((e: unknown) => {
      if (!isStale(e)) reportError(e);
    });
  }, [reportError]);
  useEffect(() => () => {
    currentId.current = null;
    stopRunning();
  }, [stopRunning]);

  /**
   * Runs a find for these inputs: the bounds converted first, then the stream. With `keep` (the case or the zone changed
   * under the run on screen) what is drawn stays until this run settles.
   */
  const start = useCallback(
    async (input: Inputs, keep = false) => {
      pendingRefresh.current = null;
      stopRunning();
      const id = newQueryId();
      currentId.current = id;
      actionSeq.current++;
      const mine = () => currentId.current === id;
      const prev = runRef.current;
      setHeld((h) => (keep ? (h ?? (prev !== null && (prev.hits.length > 0 || prev.result !== null) ? prev : null)) : null));
      setRun({ queryId: id, inputs: input, zone, request: null, hits: [], noHit: [], searched: 0, total: null, result: null, stopped: false, error: null });
      setAction(null);
      renameTab?.(tab.id, findTitle(input.value));
      /** One call of this run, tracked so a stop cancels it. */
      const track = async <T,>(qid: string, call: (qid: string) => Promise<T>): Promise<T> => {
        inflight.current.add(qid);
        try {
          return await call(qid);
        } finally {
          inflight.current.delete(qid);
        }
      };
      const fail = (e: unknown) => {
        if (!mine()) return;
        setHeld(null);
        if (isCmdError(e) && e.code === "interrupted") setRun((r) => (r?.queryId === id ? { ...r, stopped: true } : r));
        else if (!isStale(e)) setRun((r) => (r?.queryId === id ? { ...r, error: messageOf(e) } : r));
      };
      let request: FindRequest;
      try {
        const bounds: Array<string | null> = [null, null];
        for (const [i, text] of [input.from, input.to].entries()) {
          if (text === "") continue;
          bounds[i] = await track(newQueryId(), (qid) => zoneToUtc(text, zone, i === 1, `${slot}:time`, qid));
          if (!mine()) return;
        }
        request = { value: input.value, mode: input.mode, hosts: input.hosts, from: bounds[0], to: bounds[1] };
        setRun((r) => (r?.queryId === id ? { ...r, request } : r));
        await listening.current;
        if (!mine()) return;
      } catch (e) {
        fail(e);
        return;
      }
      try {
        const result = await track(id, (qid) => findRun(request, zone, slot, qid));
        if (!mine()) return;
        setHeld(null);
        setRun((r) =>
          r?.queryId === id ? { ...r, hits: result.hits, noHit: result.no_hit, searched: result.searched.length, total: result.total, result } : r,
        );
      } catch (e) {
        fail(e);
      }
    },
    [stopRunning, renameTab, tab.id, slot, zone],
  );
  const findNow = () => void start({ value, mode, hosts, from, to });

  // F on a cell: the value it opened with is searched at once (exact), and focus is in the tab.
  const startRef = useRef(start);
  useEffect(() => {
    startRef.current = start;
  });
  useEffect(() => {
    if (opened !== "") void startRef.current({ value: opened, mode: "exact", hosts: [], from: "", to: "" });
  }, [opened]);
  // A change that can move what the find read, or a new display zone (its `_shown` times): the run in flight is
  // stopped and dropped, and the same inputs are asked again while what is drawn stays. A run the analyst stopped, or
  // one the engine refused, is left as it is.
  //
  // The run is dropped as soon as the `case-changed` arrives, before the summary that carries the new zone: from then
  // on no progress or answer of it is drawn. The fresh run starts with the next summary, when the zone it must ask in
  // is known.
  const seenEpoch = useRef(dataEpoch);
  useEffect(() => {
    if (seenEpoch.current === dataEpoch) return;
    seenEpoch.current = dataEpoch;
    const r = runRef.current;
    if (r === null || r.error !== null || r.stopped || r.result?.cancelled === true) return;
    stopRunning();
    currentId.current = null;
    setHeld((h) => h ?? (r.hits.length > 0 || r.result !== null ? r : null));
    pendingRefresh.current = { of: r.queryId, inputs: r.inputs };
  }, [dataEpoch, stopRunning]);
  useEffect(() => {
    const pending = pendingRefresh.current;
    pendingRefresh.current = null;
    // Only the run it repeats, still the one on screen: a run started since then has cleared it already.
    const r = runRef.current;
    if (pending !== null && r?.queryId === pending.of) {
      void startRef.current(pending.inputs, true);
      return;
    }
    // Ruling R-13c: a run asked in another zone than the summary now gives (one the analyst started in the gap, before
    // the new zone was known) is asked again in it, through the same refresh, so every time shown is on the case's clock.
    if (r !== null && r.zone !== summary.display_zone && r.error === null && !r.stopped && r.result?.cancelled !== true) {
      void startRef.current(r.inputs, true);
    }
  }, [summary]);
  const focused = useRef(false);
  useEffect(() => {
    if (!active || focused.current) return;
    focused.current = true;
    inputRef.current?.focus();
  }, [active]);

  /**
   * Cancel: everything the run has in flight is stopped. While its bounds are still being converted nothing was
   * searched, so it is stopped here and the conversion's answer, whatever it is, is never drawn; once the find runs, the
   * engine answers what it searched, cancelled.
   */
  const cancel = () => {
    // Whatever runs is stopped, and no refresh is asked for afterwards.
    const pending = pendingRefresh.current;
    pendingRefresh.current = null;
    stopRunning();
    const r = runRef.current;
    if (r === null) return;
    if (pending !== null && pending.of === r.queryId) {
      // Between the change and its summary: nothing runs; what is drawn stays, an unfinished run marked stopped.
      setHeld(null);
      setRun((x) => (x?.queryId === r.queryId && x.result === null ? { ...x, stopped: true } : x));
      return;
    }
    if (r.request === null) {
      currentId.current = null;
      setHeld(null);
      setRun((x) => (x?.queryId === r.queryId ? { ...x, stopped: true } : x));
    }
  };

  // ---- the actions ----------------------------------------------------------------------------------------------------
  const [marking, setMarking] = useState(false);
  const [iocOpen, setIocOpen] = useState(false);
  const live = useRef(true);
  useEffect(() => {
    live.current = true;
    return () => {
      live.current = false;
    };
  }, []);
  /** What is drawn: the held run while a fresh one loads, else the current one. */
  const view = held ?? run;
  const request = view?.request ?? null;
  const done = view?.result ?? null;
  const hitCount = (view?.hits ?? []).reduce((n, h) => n + h.count, 0);

  /** Mark all hits suspicious: the engine names the rows (refusing past the cap, with the count), then one write. */
  const markAll = async () => {
    if (!request || marking) return;
    const seq = actionSeq.current;
    const mine = () => live.current && actionSeq.current === seq;
    setMarking(true);
    setAction(null);
    try {
      const rows = await findRowIds(request, MAX_ACTION_ROWS, `${slot}:ids`);
      if (!mine()) return;
      const outcomes = await markSet(rows);
      if (!mine()) return;
      const marked = outcomes.filter((o) => o.done).length;
      setAction({ note: `${plural(marked, "row", "rows")} marked suspicious`, error: rowRefusals(outcomes) });
    } catch (e) {
      if (mine() && !isStale(e)) setAction({ note: null, error: messageOf(e) });
    } finally {
      if (live.current) setMarking(false);
    }
  };

  // ---- the merged list's first rows, re-read on every write while the last answer stays up ------------------------------
  const previewBase = done !== null && request !== null && view !== null ? `${view.queryId}|${zone}` : null;
  const preview = useCaseRead<Listing<MergedView>>(
    active ? previewBase : null,
    change.generation,
    (next) => mergedPage({ find: request! }, PREVIEW_ROWS, 0, zone, `${slot}:preview`, next()),
    reportError,
  );
  const shownPreview = preview !== null && preview.base === previewBase ? preview : null;

  // ---- drawing -------------------------------------------------------------------------------------------------------------
  const running = view !== null && view.result === null && view.error === null && !view.stopped;
  const stoppedEarly = view !== null && (view.stopped || view.result?.cancelled === true);
  const hitRelations = new Set((view?.hits ?? []).map((h) => h.relation)).size;
  const noHitOpenDefault = done !== null && done.hits.length === 0;
  const [noHitOpen, setNoHitOpen] = useState(false);
  const showNoHit = noHitOpen || noHitOpenDefault;
  const highlighted = request !== null && (highlight ?? []).includes(request.value);
  const allOfThem = request === null ? null : allHitsTab(request);

  const time = (shown: string | null, semantics: FindHit["time_semantics"]) =>
    shown === null ? "—" : `${displaySafe(shown)}${semantics !== null && semantics !== "utc" ? " ?tz" : ""}`;


  // While a fresh run replaces the held one, the footer follows the fresh run: its progress, and Cancel.
  const fresh = held !== null && run !== null && run.queryId !== held.queryId ? run : null;
  /** Whose progress the header counts: the fresh run during a refresh (none before it starts), else what is drawn. */
  const counted = held !== null ? fresh : view;
  let footer: ReactNode = null;
  if (held !== null) {
    footer = (
      <>
        {"the case changed: finding again…"}
        {fresh !== null && fresh.total !== null && ` · searching ${fmt(fresh.searched)} of ${fmt(fresh.total)}`}
        {" · "}
        <button type="button" className="link-button" onClick={cancel}>Cancel</button>
      </>
    );
  } else if (view !== null && view.error === null) {
    if (running) {
      footer = (
        <>
          {view.total === null ? "searching…" : `searching ${fmt(view.searched)} of ${fmt(view.total)}`}
          {" · "}
          <button type="button" className="link-button" onClick={cancel}>Cancel</button>
        </>
      );
    } else {
      const notSeen = done?.hosts_not_seen ?? [];
      const head = stoppedEarly
        ? view.total === null
          ? "stopped before any dataset was searched"
          : `stopped after ${fmt(view.searched)} of ${fmt(view.total)} datasets`
        : hitCount === 0
          ? `No hit in ${plural(view.searched, "dataset", "datasets")} searched`
          : `${plural(hitCount, "hit", "hits")} in ${plural(hitRelations, "dataset", "datasets")}`;
      footer = (
        <>
          {head}
          {view.noHit.length > 0 && (
            <>
              {` · ${plural(view.noHit.length, "dataset", "datasets")} searched with no hit `}
              {!noHitOpenDefault && (
                <button type="button" className="link-button" aria-expanded={showNoHit} onClick={() => setNoHitOpen((o) => !o)}>
                  {showNoHit ? "list ▴" : "list ▾"}
                </button>
              )}
            </>
          )}
          {done !== null && ` · ${notSeen.length === 0 ? "every host searched was seen" : `${notSeen.map((h) => displaySafe(h)).join(", ")}: not seen`}`}
        </>
      );
    }
  }

  return (
    <div className="find">
      <div className="find-head">
        <h2>Find everywhere</h2>
        <span className="find-tagline">one value, every dataset, every host</span>
        {counted !== null && counted.total !== null && (
          <span className="find-counter">{`${fmt(counted.searched)} of ${plural(counted.total, "dataset", "datasets")} searched`}</span>
        )}
      </div>

      <form
        className="find-inputs"
        onSubmit={(e) => {
          e.preventDefault();
          findNow();
        }}
      >
        <input
          ref={inputRef}
          type="text"
          className="find-value"
          aria-label="Find value"
          placeholder="a value: an address, a name, a hash…"
          spellCheck={false}
          value={value}
          onChange={(e) => setValue(e.target.value)}
        />
        <span className="find-modes" role="group" aria-label="Match">
          {MODES.map(([m, label]) => (
            <button key={m} type="button" aria-pressed={mode === m} className={mode === m ? "find-toggle find-toggle-on" : "find-toggle"} onClick={() => setMode(m)}>
              {label}
            </button>
          ))}
        </span>
        <span className="find-pop">
          <button ref={hostsButton} type="button" className="find-toggle" aria-expanded={hostsOpen} onClick={() => setHostsOpen((o) => !o)}>
            {hosts.length === 0 ? `Hosts: all ${fmt(summary.hosts.length)} ▾` : `Hosts: ${fmt(hosts.length)} of ${fmt(summary.hosts.length)} ▾`}
          </button>
          {hostsOpen && (
            <Popover label="Hosts" anchor={hostsButton} onClose={closeHosts} className="find-popover">
              {summary.hosts.map((h) => (
                <label key={h} className="find-check">
                  <input
                    type="checkbox"
                    checked={hosts.includes(h)}
                    onChange={() => setHosts((cur) => (cur.includes(h) ? cur.filter((x) => x !== h) : [...cur, h]))}
                  />
                  {displaySafe(h)}
                </label>
              ))}
              {summary.hosts.length === 0 && <p className="find-note">The case names no host.</p>}
              <button type="button" className="link-button" onClick={() => setHosts([])}>every host</button>
            </Popover>
          )}
        </span>
        <span className="find-pop">
          <button ref={timeButton} type="button" className="find-toggle" aria-expanded={timeOpen} onClick={() => setTimeOpen((o) => !o)}>
            {from === "" && to === "" ? "time: any ▾" : `time: ${from === "" ? "…" : displaySafe(from)} to ${to === "" ? "…" : displaySafe(to)} ▾`}
          </button>
          {timeOpen && (
            <Popover label="Time range" anchor={timeButton} onClose={closeTime} className="find-popover">
              <label className="find-field">
                From
                <input type="text" value={from} placeholder="YYYY-MM-DD HH:MM:SS" spellCheck={false} onChange={(e) => setFrom(e.target.value)} />
              </label>
              <label className="find-field">
                To
                <input type="text" value={to} placeholder="YYYY-MM-DD HH:MM:SS" spellCheck={false} onChange={(e) => setTo(e.target.value)} />
              </label>
              <p className="find-note">{`Times are in ${displaySafe(zone)}, both included. Datasets with no primary time are left out of a range.`}</p>
              <button type="button" className="link-button" onClick={() => (setFrom(""), setTo(""))}>any time</button>
            </Popover>
          )}
        </span>
        <button type="submit" className="find-go">Find</button>
      </form>

      {view?.error != null && <p role="alert" className="find-error">{displaySafe(view.error)}</p>}

      <div className="find-panel">
        <table className="find-table" aria-label="Find results">
          <thead>
            <tr>
              <th>Dataset</th>
              <th>Column</th>
              <th>Host</th>
              <th className="find-num">Hits</th>
              <th>First seen</th>
              <th>Last seen</th>
              <th className="find-open">Open</th>
            </tr>
          </thead>
          <tbody>
            {(view?.hits ?? []).map((h) => {
              const rows = hitRowsTab(h);
              return (
                <tr key={`${h.relation}\u0000${h.column}\u0000${h.host ?? ""}`}>
                  <td className="find-name">{displaySafe(h.relation)}</td>
                  <td className="find-name">{displaySafe(h.column)}</td>
                  <td className="find-host">{h.host === null ? <span className="find-faint">no host</span> : displaySafe(h.host)}</td>
                  <td className="find-num">{fmt(h.count)}</td>
                  <td>{time(h.first_shown, h.time_semantics)}</td>
                  <td>{time(h.last_shown, h.time_semantics)}</td>
                  <td className="find-open">
                    <button type="button" className="link-button" aria-label={`rows of ${displaySafe(h.relation)} ${displaySafe(h.column)} ${h.host === null ? "no host" : displaySafe(h.host)}`} onClick={() => openScoped(rows)}>
                      rows →
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {view === null && <p className="find-note find-pad">Type a value and press Enter: every dataset of the case is searched, on every host.</p>}
        <p className="find-footer" role="status" aria-label="Find progress">{footer}</p>
        {showNoHit && view !== null && view.noHit.length > 0 && (
          <ul className="find-nohit" aria-label="Datasets with no hit">
            {view.noHit.map((r) => <li key={r}>{displaySafe(r)}</li>)}
          </ul>
        )}
      </div>

      {done !== null && request !== null && view!.hits.length > 0 && (
        <>
          <div className="find-actions">
            <button type="button" className="find-primary" onClick={() => allOfThem && openScoped(allOfThem)}>Open all hits as one time-ordered tab</button>
            <button type="button" onClick={() => setIocOpen(true)}>Add as IOC…</button>
            <button
              type="button"
              className="find-mark"
              disabled={marking || stoppedEarly}
              title={stoppedEarly ? "The find was stopped: find again to mark every hit" : undefined}
              onClick={() => void markAll()}
            >
              {`Mark all ${fmt(hitCount)} suspicious`}
            </button>
            <button type="button" disabled={highlighted} onClick={() => addHighlight?.(request.value)}>
              {highlighted ? "Highlighted in every grid" : "Highlight in every grid"}
            </button>
          </div>
          {action?.error != null && <p role="alert" className="find-error">{displaySafe(action.error)}</p>}
          <p className="find-note" role="status" aria-label="Find action">{action?.note ?? ""}</p>
          <div className="find-preview">
            <div className="find-preview-head">
              {`All hits, time order · ${shownPreview?.value?.truncated ? `first ${PREVIEW_ROWS}` : "all"}`}
            </div>
            {shownPreview?.error !== undefined && <p role="alert" className="find-error">{displaySafe(messageOf(shownPreview.error))}</p>}
            <table className="find-table" aria-label="All hits, time order">
              <tbody>
                {(shownPreview?.value?.items ?? []).map(({ row, display_time }) => (
                  <tr key={row.row_id}>
                    <td className="find-glyph"><MarkGlyph mark={row.mark} /></td>
                    <td>{display_time !== null ? displaySafe(display_time) : row.time !== null ? `${displaySafe(row.time)} ?tz` : "—"}</td>
                    <td className="find-host">{row.host === null ? <span className="find-faint">no host</span> : displaySafe(row.host)}</td>
                    <td className="find-name">{displaySafe(row.relation)}</td>
                    <td>{displaySafe(row.summary)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="find-note find-pad">each row keeps its own dataset&apos;s marks and opens in its own grid · ?tz rows sort by the written value and say so</p>
          </div>
          {iocOpen && <IocForm value={request.value} onClose={() => setIocOpen(false)} />}
        </>
      )}
    </div>
  );
}
