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
//
// A dataset the value is found in more than 1,000,000 rows of is a note in place of its hits (the engine counts no
// further): *Open rows* opens the rows it found there, as a hit's *rows →* does, and *Break down* asks the same find of
// that dataset alone, broken down, whose hits then take the note's place. All hits and Mark all leave such a dataset
// out, and each says so in the engine's words (`notes.ts`).
//
// What a run is at any moment (converting its bounds, running, waiting for the summary to be asked again, stopped,
// done, refused) is one state machine, `lifecycle.ts`: this file sends it what happens and draws its state.
import { useCallback, useEffect, useRef, useState, useSyncExternalStore, type ReactNode } from "react";
import { findRowIds, markSet, mergedPage, newQueryId } from "../api";
import type { FindHit } from "../contract/generated/FindHit";
import type { FindMode } from "../contract/generated/FindMode";
import { MAX_ACTION_ROWS } from "../contract/generated/limits";
import type { MergedListing } from "../contract/generated/MergedListing";
import type { MergedView } from "../contract/generated/MergedView";
import IocForm from "../records/IocForm";
import MarkGlyph from "../records/MarkGlyph";
import { FromTrace } from "../records/TraceMarks";
import { isStale, messageOf, markReport } from "../records/outcomes";
import { useCaseRead } from "../records/useCaseRead";
import { useShell } from "../shell/context";
import { findTitle, type Tab } from "../shell/tabs";
import { displaySafe } from "../text";
import Popover from "../grid/Popover";
import { drawnIsCurrent, heldOf, runOf, type Inputs, type Run } from "./lifecycle";
import LeftOut from "./LeftOut";
import { commonNote } from "./notes";
import { allHitsTab, hitRowsTab } from "./open";
import { FindRunner } from "./runner";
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
/** How far a stopped run got, in the footer's words. */
const stoppedAt = (run: Run) =>
  run.total === null ? "stopped before any dataset was searched" : `stopped after ${fmt(run.searched)} of ${fmt(run.total)} datasets`;

/** Whose an action's answer is: the run, and the relations its find breaks down (a break down changes what it acts on). */
const actionKey = (run: Run) => `${run.id}|${JSON.stringify(run.request?.break_down ?? [])}`;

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
  // The run's whole life is the machine's (`lifecycle.ts`); the runner holds its state and makes its backend calls.
  const [runner] = useState(() => new FindRunner(slot));
  const life = useSyncExternalStore(runner.subscribe, runner.current);
  useEffect(() => {
    runner.setErrorHandler(reportError);
  }, [runner, reportError]);
  // Listening starts before the first find is sent, so its first relation is never missed; leaving stops what runs.
  useEffect(() => runner.attach(), [runner]);

  /** The analyst's find for these inputs, in the display zone the window has now. */
  const start = (inputs: Inputs) => {
    renameTab?.(tab.id, findTitle(inputs.value));
    runner.send({ type: "start", id: newQueryId(), inputs, zone });
  };
  const findNow = () => start({ value, mode, hosts, from, to });

  // F on a cell: the value it opened with is searched at once (exact), and focus is in the tab.
  const startRef = useRef(start);
  useEffect(() => {
    startRef.current = start;
  });
  useEffect(() => {
    if (opened !== "") startRef.current({ value: opened, mode: "exact", hosts: [], from: "", to: "" });
  }, [opened]);
  // A change that can move what the find read, or a new display zone (its `_shown` times), is told to the machine as
  // soon as the `case-changed` arrives, before the summary that carries the new zone; the summary is told when it
  // arrives. This effect is declared first on purpose: when one commit brings both, the change is sent before the
  // summary that answers it.
  const seenEpoch = useRef(dataEpoch);
  useEffect(() => {
    if (seenEpoch.current === dataEpoch) return;
    seenEpoch.current = dataEpoch;
    runner.send({ type: "case-changed" });
  }, [dataEpoch, runner]);
  useEffect(() => {
    runner.send({ type: "summary", zone: summary.display_zone, id: newQueryId() });
  }, [summary, runner]);
  const focused = useRef(false);
  useEffect(() => {
    if (!active || focused.current) return;
    focused.current = true;
    inputRef.current?.focus();
  }, [active]);
  const cancel = () => runner.send({ type: "cancel" });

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
  /** The run the machine is on, and the one held on screen while a run asked again in its place loads. */
  const run = runOf(life);
  const held = heldOf(life);
  /** What is drawn: the held run while a fresh one loads, else the current one. */
  const view = held ?? run;
  const request = view?.request ?? null;
  const done = view?.result ?? null;
  const hitCount = (view?.hits ?? []).reduce((n, h) => n + h.count, 0);
  /**
   * Whether what is drawn was found in the case as it is now. The actions act on the case as it is (Mark all names its
   * rows again, Open all and Highlight search it, Add as IOC records the value in it), so while the lines are from
   * before a change they are off: the analyst would act on rows other than those shown (final review I1).
   */
  const current = drawnIsCurrent(life);
  const staleTitle = current ? undefined : "The case changed: wait for the find to answer again";
  /**
   * What the last action said: a confirmation, or the engine's refusal. It belongs to the run it was asked under (`of`):
   * once another run is the machine's, it is no longer shown, and an answer still on its way is not drawn.
   */
  const [action, setAction] = useState<{ of: string; note: string | null; error: string | null; leftOut: string[] } | null>(null);
  // Also tied to the find's broken-down relations: a Mark all from before a break down named what it left out then.
  const actionOf = run === null ? null : actionKey(run);
  const shownAction = action !== null && action.of === actionOf ? action : null;

  /** Mark all hits suspicious: the engine names the rows (refusing past the cap, with the count), then one write. */
  const markAll = async () => {
    if (!request || run === null || marking || !drawnIsCurrent(runner.current())) return;
    const of = actionKey(run);
    const mine = () => {
      const now = runOf(runner.current());
      return live.current && now !== null && actionKey(now) === of;
    };
    setMarking(true);
    setAction(null);
    try {
      // The datasets found in too many rows are left out (`left_out`), and the note says so under the action.
      const { ids: rows, left_out: leftOut } = await findRowIds(request, MAX_ACTION_ROWS, `${slot}:ids`);
      if (!mine()) return;
      const outcomes = await markSet(rows);
      if (!mine()) return;
      // A row done with a reason was left as it was (another analyst's Malicious flag): not counted, its reason shown.
      const marked = outcomes.filter((o) => o.done && o.reason === null).length;
      const { refused, note } = markReport(outcomes);
      const said = `${plural(marked, "row", "rows")} marked suspicious`;
      setAction({ of, note: note === null ? said : `${said} · ${note}`, error: refused, leftOut });
    } catch (e) {
      if (mine() && !isStale(e)) setAction({ of, note: null, error: messageOf(e), leftOut: [] });
    } finally {
      if (live.current) setMarking(false);
    }
  };

  // ---- the merged list's first rows, re-read on every write while the last answer stays up ------------------------------
  // A break down changes the find the preview lists (its relation is in from then on): it is read again.
  const previewBase = done !== null && request !== null && view !== null ? `${view.id}|${zone}|${JSON.stringify(request.break_down)}` : null;
  const preview = useCaseRead<MergedListing<MergedView>>(
    active ? previewBase : null,
    change.generation,
    (next) => mergedPage({ find: request! }, PREVIEW_ROWS, 0, zone, `${slot}:preview`, next()),
    reportError,
  );
  const shownPreview = preview !== null && preview.base === previewBase ? preview : null;

  // ---- drawing -------------------------------------------------------------------------------------------------------------
  const searching = life.phase === "converting" || life.phase === "running";
  /** The case changed under what is drawn, and it is being asked again (or will be, once the summary arrives). */
  const refreshing = life.phase === "awaiting-summary" || (searching && held !== null);
  const ended = life.phase === "stopping" || life.phase === "stopped";
  /**
   * A run asked again was stopped: what is drawn is still the run from before the change (`held`), and the footer says
   * the lines are from then.
   */
  const refreshStopped = ended && held !== null;
  /**
   * Cancel ended what is drawn short of a whole answer. A stopped run that has one is drawn as whole: Cancel reached a
   * find that had finished, or dropped the refresh of a completed one before it started, whose answer stays as it was.
   */
  const stoppedEarly = ended && !refreshStopped && done?.cancelled !== false;
  const hitRelations = new Set((view?.hits ?? []).map((h) => h.relation)).size;
  const noHitOpenDefault = done !== null && done.hits.length === 0 && done.common.length === 0;
  const common = view?.common ?? [];
  /** A note is broken down only on the done run drawn: while one runs, or one held is drawn, there is nothing to ask of. */
  const canBreak = life.phase === "done" && current;
  const [noHitOpen, setNoHitOpen] = useState(false);
  const showNoHit = noHitOpen || noHitOpenDefault;
  const highlighted = request !== null && (highlight ?? []).includes(request.value);
  const allOfThem = request === null ? null : allHitsTab(request);

  const time = (shown: string | null, semantics: FindHit["time_semantics"]) =>
    shown === null ? "—" : `${displaySafe(shown)}${semantics !== null && semantics !== "utc" ? " ?tz" : ""}`;

  /** Whose progress the header counts: the machine's run (the fresh one during a refresh); none while it waits to start. */
  const counted = life.phase === "awaiting-summary" ? null : run;
  let footer: ReactNode = null;
  if (refreshing) {
    // While a fresh run replaces the held one, the footer follows the fresh run: its progress, and Cancel.
    footer = (
      <>
        {"the case changed: finding again…"}
        {searching && run !== null && run.total !== null && ` · searching ${fmt(run.searched)} of ${fmt(run.total)}`}
        {" · "}
        <button type="button" className="link-button" onClick={cancel}>Cancel</button>
      </>
    );
  } else if (view !== null && life.phase !== "refused") {
    if (searching) {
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
        ? stoppedAt(view)
        : hitCount === 0
          ? common.length === 0
            ? `No hit in ${plural(view.searched, "dataset", "datasets")} searched`
            : `${plural(view.searched, "dataset", "datasets")} searched`
          : `${plural(hitCount, "hit", "hits")} in ${plural(hitRelations, "dataset", "datasets")}`;
      /** What is drawn, in words: how it ended, the datasets with no hit, the hosts not seen. */
      const account = (
        <>
          {head}
          {common.length > 0 && ` · ${plural(common.length, "dataset", "datasets")} found in too many rows`}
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
      // A stopped refresh: the note stays, with how far the refresh got, so the lines are known to be from before the
      // change; their own account follows when the run they are from had its whole answer.
      footer =
        refreshStopped && run !== null ? (
          <>
            {`the case changed: finding again ${stoppedAt(run)}`}
            {done !== null && (
              <>
                {" · before the change: "}
                {account}
              </>
            )}
          </>
        ) : (
          account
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
        {common.length > 0 && (
          <ul className="find-common" aria-label="Found in too many rows">
            {common.map((c) => {
              const name = displaySafe(c.relation);
              const breaking = view!.breaking.includes(c.relation);
              return (
                <li key={c.relation}>
                  <span>{commonNote(c)}</span>
                  <button
                    type="button"
                    className="link-button"
                    aria-label={`Open rows of ${name}`}
                    disabled={c.open.length === 0}
                    title={c.open.length === 0 ? "Too many conditions to open in one grid: narrow the search" : undefined}
                    onClick={() => openScoped(hitRowsTab(c))}
                  >
                    Open rows
                  </button>
                  <button
                    type="button"
                    className="link-button"
                    aria-label={`Break down ${name}`}
                    disabled={!canBreak || breaking}
                    title={canBreak ? undefined : "Wait for the find to answer"}
                    onClick={() => runner.send({ type: "break-down", id: newQueryId(), relation: c.relation })}
                  >
                    {breaking ? "Breaking down…" : "Break down"}
                  </button>
                </li>
              );
            })}
          </ul>
        )}
        {view?.breakError != null && <p role="alert" className="find-error find-pad">{displaySafe(view.breakError)}</p>}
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
            <button type="button" className="find-primary" disabled={!current} title={staleTitle} onClick={() => allOfThem && openScoped(allOfThem)}>
              Open all hits as one time-ordered tab
            </button>
            <button type="button" disabled={!current} title={staleTitle} onClick={() => setIocOpen(true)}>Add as IOC…</button>
            <button
              type="button"
              className="find-mark"
              disabled={marking || stoppedEarly || !current}
              title={staleTitle ?? (stoppedEarly ? "The find was stopped: find again to mark every hit" : undefined)}
              onClick={() => void markAll()}
            >
              {`Mark all ${fmt(hitCount)} suspicious`}
            </button>
            <button type="button" disabled={highlighted || !current} title={staleTitle} onClick={() => addHighlight?.(request.value)}>
              {highlighted ? "Highlighted in every grid" : "Highlight in every grid"}
            </button>
          </div>
          {shownAction?.error != null && <p role="alert" className="find-error">{displaySafe(shownAction.error)}</p>}
          <p className="find-note" role="status" aria-label="Find action">{shownAction?.note ?? ""}</p>
          <LeftOut label="Left out of mark all" relations={shownAction?.leftOut ?? []} />
          <div className="find-preview">
            <div className="find-preview-head">
              {`All hits, time order · ${shownPreview?.value?.truncated ? `first ${PREVIEW_ROWS}` : "all"}`}
            </div>
            <LeftOut label="Left out of all hits" relations={shownPreview?.value?.left_out ?? []} />
            {shownPreview?.error !== undefined && <p role="alert" className="find-error">{displaySafe(messageOf(shownPreview.error))}</p>}
            <table className="find-table" aria-label="All hits, time order">
              <tbody>
                {(shownPreview?.value?.items ?? []).map(({ row, display_time }) => (
                  <tr key={row.row_id}>
                    <td className="find-glyph"><MarkGlyph mark={row.mark} /></td>
                    <td>{display_time !== null ? displaySafe(display_time) : row.time !== null ? `${displaySafe(row.time)} ?tz` : "—"}</td>
                    <td className="find-host">{row.host === null ? <span className="find-faint">no host</span> : displaySafe(row.host)}</td>
                    <td className="find-name">
                      {displaySafe(row.relation)}
                      {row.derived && <> <FromTrace /></>}
                    </td>
                    <td>{displaySafe(row.summary)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p className="find-note find-pad">each row keeps its own dataset&apos;s marks and opens in its own grid · ?tz rows sort by the written value and say so</p>
          </div>
          {iocOpen && current && <IocForm value={request.value} onClose={() => setIocOpen(false)} />}
        </>
      )}
    </div>
  );
}
