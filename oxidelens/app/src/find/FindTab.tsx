// Find everywhere (screen 04, left half): one value, every dataset, every host. A Find tab opens from the top bar's
// *Find…* (empty) or from F on a grid cell (that cell's value, exact, searched at once). It is not saved with the tabs.
//
// Inputs: the value, exact / contains / /24, the hosts (all, or some of the case's), and a time range typed in the
// display zone. The range is sent as UTC text: the engine converts each bound through the date-range chip's own
// command (`date_range_chip` on a UTC timestamp column, one bound at a time), and the screen reads the bound it wrote.
//
// The find streams (ruling Q8): `find_run` on the tab's slot sends `find-progress` after each relation, drawn only while
// its query id is the find shown, and answers the whole `FindResult` last. A newer find, or *Cancel*, stops the one
// running; the lines that arrived stay, and the footer says how far it got. The engine refuses a value it cannot find
// (an empty one, one too long, a /24 of anything but an IPv4 address) and the screen shows its reason: it judges no
// value itself. Every text from the case goes through `displaySafe`; every time is the engine's `_shown` text.
//
// A write to the case keeps what is drawn: a change that can move the data (a load, a catalog change, the zone) says
// the lines may be out of date and offers to find again; the preview of the merged list follows every write.
import { useCallback, useEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { columns as readColumns, dateRangeChip, findRowIds, findRun, isCmdError, markSet, mergedPage, newQueryId, onFindProgress, queryCancel } from "../api";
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
import { allHitsTab, hitRowsTab } from "./open";
import "./find.css";

const fmt = (n: number) => n.toLocaleString("en-US");
const plural = (n: number, one: string, many: string) => `${fmt(n)} ${n === 1 ? one : many}`;
/** How many rows of the merged list the tab previews under its actions (screen 04). */
const PREVIEW_ROWS = 8;
/** The `case-changed` kinds that move nothing a find reads: the analyst's own notes on the data. */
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
  /** The data epoch it was asked at: a later one means the case moved under it. */
  epoch: number;
}

/** A counter that rises with each `case-changed` that can move the data a find reads (as the Overview's). */
function useDataEpoch(change: { generation: number; kinds: string[] }): number {
  const [seen, setSeen] = useState({ generation: change.generation, epoch: 0 });
  if (seen.generation === change.generation) return seen.epoch;
  const epoch = change.kinds.every((k) => KEEPS_DATA.has(k)) ? seen.epoch : seen.epoch + 1;
  setSeen({ generation: change.generation, epoch });
  return epoch;
}

/** The UTC timestamp column the engine converts typed bounds on: the first relation whose primary time is one. */
async function conversionColumn(relations: ReadonlyArray<{ name: string; primary_time: string | null }>, slot: string, live: () => boolean) {
  for (const r of relations) {
    if (r.primary_time === null) continue;
    const cols = await readColumns(r.name, slot);
    if (!live()) return null;
    const c = cols.find((x) => x.name === r.primary_time);
    if (c && c.sql_type === "TIMESTAMP" && c.time_semantics === "utc") return { relation: r.name, column: c.name };
  }
  throw new Error("no dataset has a UTC primary time to convert the time range with");
}

export default function FindTab({ tab, active }: { tab: Tab; active: boolean }): ReactNode {
  const { summary, change, reportError, openScoped, addHighlight, highlight, renameTab } = useShell();
  const zone = summary.display_zone;
  const slot = `tab:${tab.id}:find`;
  const dataEpoch = useDataEpoch(change);
  const epochRef = useRef(dataEpoch);
  useEffect(() => {
    epochRef.current = dataEpoch;
  });

  // ---- inputs ---------------------------------------------------------------------------------------------------------
  const opened = tab.find?.value ?? "";
  const [value, setValue] = useState(opened);
  const [mode, setMode] = useState<FindMode>("exact");
  const [hosts, setHosts] = useState<string[]>([]);
  const [hostsOpen, setHostsOpen] = useState(false);
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [timeOpen, setTimeOpen] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);

  // ---- the run ------------------------------------------------------------------------------------------------------------
  const [run, setRun] = useState<Run | null>(null);
  /** What the last action said: a confirmation, or the engine's refusal. A new find clears it. */
  const [action, setAction] = useState<{ note: string | null; error: string | null } | null>(null);

  /** The find on screen: progress and answers for any other id are never drawn. */
  const currentId = useRef<string | null>(null);
  /** The find still running, if any: the one a newer find or leaving stops. */
  const runningId = useRef<string | null>(null);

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

  /** Stops the running find, if any (its answer, cancelled, is dropped when it is no longer the one shown). */
  const stopRunning = useCallback(() => {
    const id = runningId.current;
    if (id === null) return;
    runningId.current = null;
    void queryCancel([id]).catch((e: unknown) => {
      if (!isStale(e)) reportError(e);
    });
  }, [reportError]);
  useEffect(() => () => {
    currentId.current = null;
    stopRunning();
  }, [stopRunning]);

  /** Runs a find for these inputs: the bounds converted first, then the stream. */
  const start = useCallback(
    async (input: Inputs) => {
      stopRunning();
      const id = newQueryId();
      currentId.current = id;
      runningId.current = id;
      const mine = () => currentId.current === id;
      setRun({ queryId: id, inputs: input, request: null, hits: [], noHit: [], searched: 0, total: null, result: null, stopped: false, error: null, epoch: epochRef.current });
      setAction(null);
      renameTab?.(tab.id, findTitle(input.value));
      const fail = (e: unknown) => {
        if (!mine()) return;
        runningId.current = null;
        if (isCmdError(e) && e.code === "interrupted") setRun((r) => (r?.queryId === id ? { ...r, stopped: true } : r));
        else if (!isStale(e)) setRun((r) => (r?.queryId === id ? { ...r, error: messageOf(e) } : r));
      };
      let request: FindRequest;
      try {
        const bounds: Array<string | null> = [null, null];
        if (input.from !== "" || input.to !== "") {
          const on = await conversionColumn(summary.relations, `${slot}:time`, mine);
          if (on === null) return;
          for (const [i, text] of [input.from, input.to].entries()) {
            if (text === "") continue;
            const chip = await dateRangeChip(on.relation, on.column, text, null, zone, `${slot}:time`);
            if (!mine()) return;
            const f = chip.filter;
            if (!("op" in f) || f.op !== "gte" || typeof f.value !== "string") throw new Error("the engine gave no UTC time for the range");
            bounds[i] = f.value;
          }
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
        const result = await findRun(request, zone, slot, id);
        if (!mine()) return;
        runningId.current = null;
        setRun((r) =>
          r?.queryId === id ? { ...r, hits: result.hits, noHit: result.no_hit, searched: result.searched.length, total: result.total, result } : r,
        );
      } catch (e) {
        fail(e);
      }
    },
    [stopRunning, renameTab, tab.id, summary.relations, slot, zone],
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
  const focused = useRef(false);
  useEffect(() => {
    if (!active || focused.current) return;
    focused.current = true;
    inputRef.current?.focus();
  }, [active]);

  const cancel = () => {
    const id = runningId.current;
    if (id === null) return;
    void queryCancel([id]).catch((e: unknown) => {
      if (!isStale(e)) reportError(e);
    });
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
  const request = run?.request ?? null;
  const done = run?.result ?? null;
  const hitCount = (run?.hits ?? []).reduce((n, h) => n + h.count, 0);

  /** Mark all hits suspicious: the engine names the rows (refusing past the cap, with the count), then one write. */
  const markAll = async () => {
    if (!run || !request || marking) return;
    const id = run.queryId;
    const mine = () => live.current && currentId.current === id;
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
  const previewBase = done !== null && request !== null && run !== null ? `${run.queryId}|${zone}` : null;
  const preview = useCaseRead<Listing<MergedView>>(
    active ? previewBase : null,
    change.generation,
    (next) => mergedPage({ find: request! }, PREVIEW_ROWS, 0, zone, `${slot}:preview`, next()),
    reportError,
  );
  const shownPreview = preview !== null && preview.base === previewBase ? preview : null;

  // ---- drawing -------------------------------------------------------------------------------------------------------------
  const relationInfo = (name: string) => summary.relations.find((r) => r.name === name);
  const running = run !== null && run.result === null && run.error === null && !run.stopped;
  const stoppedEarly = run !== null && (run.stopped || run.result?.cancelled === true);
  const hitRelations = new Set((run?.hits ?? []).map((h) => h.relation)).size;
  const noHitOpenDefault = done !== null && done.hits.length === 0;
  const [noHitOpen, setNoHitOpen] = useState(false);
  const showNoHit = noHitOpen || noHitOpenDefault;
  const stale = run !== null && run.epoch !== dataEpoch;
  const highlighted = request !== null && (highlight ?? []).includes(request.value);
  const allOfThem = request === null ? null : allHitsTab(request);

  const time = (shown: string | null, semantics: FindHit["time_semantics"]) =>
    shown === null ? "—" : `${displaySafe(shown)}${semantics !== null && semantics !== "utc" ? " ?tz" : ""}`;

  const onPopoverKey = (e: KeyboardEvent, close: () => void) => {
    if (e.key !== "Escape") return;
    e.preventDefault();
    e.stopPropagation();
    close();
  };

  let footer: ReactNode = null;
  if (run !== null && run.error === null) {
    if (running) {
      footer = (
        <>
          {run.total === null ? "searching…" : `searching ${fmt(run.searched)} of ${fmt(run.total)}`}
          {" · "}
          <button type="button" className="link-button" onClick={cancel}>Cancel</button>
        </>
      );
    } else {
      const notSeen = done?.hosts_not_seen ?? [];
      const head = stoppedEarly
        ? run.total === null
          ? "stopped before any dataset was searched"
          : `stopped after ${fmt(run.searched)} of ${fmt(run.total)} datasets`
        : hitCount === 0
          ? `No hit in ${plural(run.searched, "dataset", "datasets")} searched`
          : `${plural(hitCount, "hit", "hits")} in ${plural(hitRelations, "dataset", "datasets")}`;
      footer = (
        <>
          {head}
          {run.noHit.length > 0 && (
            <>
              {` · ${plural(run.noHit.length, "dataset", "datasets")} searched with no hit `}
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
        {run !== null && run.total !== null && <span className="find-counter">{`${fmt(run.searched)} of ${plural(run.total, "dataset", "datasets")} searched`}</span>}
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
          <button type="button" className="find-toggle" aria-expanded={hostsOpen} onClick={() => setHostsOpen((o) => !o)}>
            {hosts.length === 0 ? `Hosts: all ${fmt(summary.hosts.length)} ▾` : `Hosts: ${fmt(hosts.length)} of ${fmt(summary.hosts.length)} ▾`}
          </button>
          {hostsOpen && (
            <div className="find-popover" role="group" aria-label="Hosts" onKeyDown={(e) => onPopoverKey(e, () => setHostsOpen(false))}>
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
            </div>
          )}
        </span>
        <span className="find-pop">
          <button type="button" className="find-toggle" aria-expanded={timeOpen} onClick={() => setTimeOpen((o) => !o)}>
            {from === "" && to === "" ? "time: any ▾" : `time: ${from === "" ? "…" : displaySafe(from)} to ${to === "" ? "…" : displaySafe(to)} ▾`}
          </button>
          {timeOpen && (
            <div className="find-popover" role="group" aria-label="Time range" onKeyDown={(e) => onPopoverKey(e, () => setTimeOpen(false))}>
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
            </div>
          )}
        </span>
        <button type="submit" className="find-go">Find</button>
      </form>

      {run?.error != null && <p role="alert" className="find-error">{displaySafe(run.error)}</p>}
      {stale && (
        <p className="find-note">
          {"The case changed since this find. "}
          <button type="button" className="link-button" onClick={() => void start(run.inputs)}>
            Find again
          </button>
        </p>
      )}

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
            {(run?.hits ?? []).map((h) => {
              const rows = request === null ? null : hitRowsTab(h, request, relationInfo(h.relation));
              return (
                <tr key={`${h.relation}\u0000${h.column}\u0000${h.host ?? ""}`}>
                  <td className="find-name">{displaySafe(h.relation)}</td>
                  <td className="find-name">{displaySafe(h.column)}</td>
                  <td className="find-host">{h.host === null ? <span className="find-faint">no host</span> : displaySafe(h.host)}</td>
                  <td className="find-num">{fmt(h.count)}</td>
                  <td>{time(h.first_shown, h.time_semantics)}</td>
                  <td>{time(h.last_shown, h.time_semantics)}</td>
                  <td className="find-open">
                    {rows !== null ? (
                      <button type="button" className="link-button" aria-label={`rows of ${displaySafe(h.relation)} ${displaySafe(h.column)}`} onClick={() => openScoped(rows)}>rows →</button>
                    ) : allOfThem !== null ? (
                      <button type="button" className="link-button" title="A /24 find's rows are listed with every hit" onClick={() => openScoped(allOfThem)}>in all hits →</button>
                    ) : null}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        {run === null && <p className="find-note find-pad">Type a value and press Enter: every dataset of the case is searched, on every host.</p>}
        <p className="find-footer" role="status" aria-label="Find progress">{footer}</p>
        {showNoHit && run !== null && run.noHit.length > 0 && (
          <ul className="find-nohit" aria-label="Datasets with no hit">
            {run.noHit.map((r) => <li key={r}>{displaySafe(r)}</li>)}
          </ul>
        )}
      </div>

      {done !== null && request !== null && run!.hits.length > 0 && (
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
