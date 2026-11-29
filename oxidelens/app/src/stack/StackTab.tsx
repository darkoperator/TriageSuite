// Stack (screen 04, right half): the values of up to four columns of one dataset, counted, rarest first or commonest
// first. A Stack tab opens from K on a grid cell, on that cell's column, over the grid's state as it was when K was
// pressed ("over: current filter", its chips shown read-only) or over the whole dataset. It is not saved with the tabs.
//
// Every number and every label is the engine's: `stack` counts the combinations a page at a time (*Show more* reads the
// next, and the footer says when more follow), each with its rows by mark, its hosts `n of N`, and its first and last
// seen as `_shown` text in the display zone. A value is drawn from its kind (ruling R-8b): NULL and the empty string as
// placeholders, any text exactly as written, through `displaySafe`. Clicking a value opens its rows with the chips the
// engine gives for its key (`stack_open_chips`). *Save stack* keeps `stack_sql`'s text as a notebook query (Q7), *Open
// as SQL* opens that text in a SQL tab, *Export CSV* writes the whole stack as the status bar's export job. The
// ready-made stacks are the starter notebook's Takajo queries, each opening in a SQL tab.
//
// What a stack is at any moment (running, waiting for the summary to be asked again, stopped, done, refused) is one
// state machine, `lifecycle.ts`: this file sends it what happens and draws its state. A write that can move the counts,
// or a new display zone, keeps what is drawn until the stack asked again answers, and while the drawn rows are from
// before the change a value cannot be opened.
import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore, type ReactNode } from "react";
import { columns as readColumns, isCmdError, newQueryId, notebookAdd, notebookList, queryCancel, stackExport, stackOpenChips, stackSql } from "../api";
import type { ColumnMeta } from "../contract/generated/ColumnMeta";
import type { GridState } from "../contract/generated/GridState";
import type { NotebookQuery } from "../contract/generated/NotebookQuery";
import type { StackOrder } from "../contract/generated/StackOrder";
import type { StackRow } from "../contract/generated/StackRow";
import type { TimeSemantics } from "../contract/generated/TimeSemantics";
import { pickCsvSavePath } from "../dialogs";
import { initialGridState } from "../grid/gridState";
import { MAX_GROUP_BY } from "../grid/groupTree";
import { stableKey } from "../grid/useGridData";
import MarkGlyph, { mostSevere } from "../records/MarkGlyph";
import { isStale, messageOf, reportFailure } from "../records/outcomes";
import { useCaseRead } from "../records/useCaseRead";
import { useShell } from "../shell/context";
import { stackTitle, type Tab } from "../shell/tabs";
import { displaySafe } from "../text";
import { drawnIsCurrent, drawnOf, heldOf, runOf, type Request } from "./lifecycle";
import { valueRowsTab } from "./open";
import { StackRunner } from "./runner";
import "./stack.css";

const fmt = (n: number) => n.toLocaleString("en-US");
const plural = (n: number, one: string, many: string) => `${fmt(n)} ${n === 1 ? one : many}`;
/**
 * The `case-changed` kinds that move nothing a stack counts: the analyst's notes on the data. Every other kind (a load,
 * a catalog change, a mark, the display zone, whose `_shown` times the stack gave) makes what is drawn out of date.
 */
const KEEPS_COUNTS: ReadonlySet<string> = new Set(["tags", "notes", "entries", "records", "views", "notebook"]);
const ORDERS: ReadonlyArray<readonly [StackOrder, string]> = [["rarest", "rarest first"], ["commonest", "commonest first"]];
const NO_COLUMNS: readonly ColumnMeta[] = [];
/** Why a value click and the export are off while the values drawn are from before a change of the case (final review I2). */
const STALE_VALUES = "the case changed: wait for the stack to be counted again";

/** A counter that rises with each `case-changed` that can move what a stack counts (as the Find tab's). */
function useCountsEpoch(change: { generation: number; kinds: string[] }): number {
  const [seen, setSeen] = useState({ generation: change.generation, epoch: 0 });
  if (seen.generation === change.generation) return seen.epoch;
  const epoch = change.kinds.every((k) => KEEPS_COUNTS.has(k)) ? seen.epoch : seen.epoch + 1;
  setSeen({ generation: change.generation, epoch });
  return epoch;
}

/** One value of a combination, as its kind says to draw it: a placeholder for NULL and the empty string, else the text. */
function Value({ value, kind }: { value: string | null; kind: StackRow["kinds"][number] }): ReactNode {
  if (kind === "null") return <span className="stack-placeholder">(null)</span>;
  if (kind === "empty") return <span className="stack-placeholder">(empty)</span>;
  return displaySafe(value ?? "");
}
/** What a value is called to a screen reader: the placeholders say what they stand for. */
const valueName = (value: string | null, kind: StackRow["kinds"][number]) =>
  kind === "null" ? "null value" : kind === "empty" ? "empty value" : displaySafe(value ?? "");

export default function StackTab({ tab, active }: { tab: Tab; active: boolean }): ReactNode {
  const { summary, change, reportError, openScoped, openSql, renameTab, exportJob, exportRunning, beginExport, endExport, caseEpoch } = useShell();
  const slot = `tab:${tab.id}:stack`;
  const zone = summary.display_zone;
  const countsEpoch = useCountsEpoch(change);

  // ---- what is asked ------------------------------------------------------------------------------------------------
  const opening = tab.stack!;
  const relation = opening.source.relation;
  /** The filter the stack can be over: the source grid's chips, search and hosts as they were when K was pressed. */
  const [filtered] = useState<GridState>(() => ({
    ...initialGridState(relation), chips: opening.source.chips, search: opening.source.search, hosts: opening.source.hosts,
  }));
  const hasFilter = filtered.chips.length > 0 || filtered.search.text !== "" || filtered.hosts.length > 0;
  const [by, setBy] = useState<string[]>([opening.column]);
  const [order, setOrder] = useState<StackOrder>("rarest");
  const [over, setOver] = useState<"filter" | "all">("filter");
  const request = useMemo<Request>(
    () => ({ state: over === "filter" ? filtered : initialGridState(relation), by, order }),
    [over, filtered, relation, by, order],
  );
  const requestKey = stableKey(request);

  // ---- the stack ----------------------------------------------------------------------------------------------------
  // Its whole life is the machine's (`lifecycle.ts`); the runner holds its state and makes its backend calls.
  const [runner] = useState(() => new StackRunner(slot));
  const life = useSyncExternalStore(runner.subscribe, runner.current);
  useEffect(() => {
    runner.setErrorHandler(reportError);
  }, [runner, reportError]);
  useEffect(() => () => runner.send({ type: "leave" }), [runner]);
  // A new request (the tab opening, a column added or removed, the order, the filter it is over) is a new stack, in the
  // display zone the window has now; the title follows the columns.
  const latest = useRef({ request, zone });
  useEffect(() => {
    latest.current = { request, zone };
  });
  useEffect(() => {
    runner.send({ type: "start", id: newQueryId(), request: latest.current.request, zone: latest.current.zone });
  }, [requestKey, runner]);
  useEffect(() => {
    renameTab?.(tab.id, stackTitle(relation, by));
  }, [renameTab, tab.id, relation, by]);
  // A change that can move the counts, or a new display zone, is told to the machine as soon as the `case-changed`
  // arrives, before the summary that carries the zone; the summary is told when it arrives. Declared in this order on
  // purpose: when one commit brings both, the change is sent before the summary that answers it.
  const seenEpoch = useRef(countsEpoch);
  useEffect(() => {
    if (seenEpoch.current === countsEpoch) return;
    seenEpoch.current = countsEpoch;
    runner.send({ type: "case-changed" });
  }, [countsEpoch, runner]);
  useEffect(() => {
    runner.send({ type: "summary", zone: summary.display_zone, id: newQueryId() });
  }, [summary, runner]);
  const cancel = () => runner.send({ type: "cancel" });
  const more = () => runner.send({ type: "more" });

  // Focus moves with the analyst into the tab K opened.
  const root = useRef<HTMLDivElement>(null);
  const focused = useRef(false);
  useEffect(() => {
    if (!active || focused.current) return;
    focused.current = true;
    root.current?.focus();
  }, [active]);

  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  // ---- the columns + column offers, and the ready-made stacks ---------------------------------------------------------
  const cols = useCaseRead<ColumnMeta[]>(active ? `cols:${relation}` : null, countsEpoch, (next) => readColumns(relation, `${slot}:cols`, next()), reportError);
  const offered = (cols?.value ?? NO_COLUMNS).filter((c) => !by.includes(c.name));
  const starter = useCaseRead<NotebookQuery[]>(active ? "starter" : null, 0, (next) => notebookList(`${slot}:notebook`, next()), reportError);
  const readyMade = (starter?.value ?? []).filter((q) => q.stack);

  // ---- the actions ----------------------------------------------------------------------------------------------------
  /** What the last action said: a confirmation, or the engine's refusal in its words. */
  const [note, setNote] = useState<{ text: string; error: boolean } | null>(null);
  const [busy, setBusy] = useState(false);

  /** The engine's SELECT of the stack as asked now. */
  const sqlOf = (r: Request) => stackSql(r.state, r.by, r.order, `${slot}:sql`);

  const saveStack = async () => {
    const r = request;
    const title = stackTitle(relation, r.by);
    setBusy(true);
    setNote(null);
    try {
      const sql = await sqlOf(r);
      await notebookAdd(title, sql, "");
      if (mounted.current) setNote({ text: `Saved to the notebook as “${title}”.`, error: false });
    } catch (e) {
      if (mounted.current && !isStale(e)) setNote({ text: messageOf(e), error: true });
    } finally {
      if (mounted.current) setBusy(false);
    }
  };

  const openAsSql = async () => {
    try {
      const sql = await sqlOf(request);
      if (mounted.current) openSql?.({ text: sql, run: false });
    } catch (e) {
      if (mounted.current) reportFailure(e, reportError);
    }
  };

  /** Every combination of the stack as asked, to a CSV file: a job the status bar cancels. */
  const exportCsv = async () => {
    const r = request;
    if (!drawnIsCurrent(runner.current())) return;
    const refuse = () => setNote({ text: "An export is running.", error: true });
    if (exportRunning?.()) return refuse();
    // The export belongs to the case and the tab it was asked in (as the SQL tab's).
    const epoch = caseEpoch?.() ?? 0;
    const holds = () => mounted.current && (caseEpoch?.() ?? 0) === epoch;
    let path: string | null;
    try {
      path = await pickCsvSavePath();
    } catch (e) {
      if (holds()) reportError(e);
      return;
    }
    if (path === null || !holds()) return;
    // The case changed while the save dialog was up: the values shown are no longer what the export would write.
    if (!drawnIsCurrent(runner.current())) return setNote({ text: STALE_VALUES, error: true });
    const queryId = newQueryId();
    if (beginExport && !beginExport({ queryId, zoneTimes: false })) return refuse();
    setNote(null);
    try {
      const report = await stackExport(r.state, r.by, r.order, path, `${slot}:export`, queryId);
      if (holds()) setNote({ text: `Exported ${plural(report.rows, "value", "values")} to ${report.path}.`, error: false });
    } catch (e) {
      if (!holds()) return;
      if (isCmdError(e) && e.code === "interrupted") setNote({ text: "Export cancelled.", error: false });
      else if (!isStale(e)) setNote({ text: messageOf(e), error: true });
    } finally {
      endExport?.(queryId);
    }
  };

  /**
   * The `stack_open_chips` read in flight, if any. A new request, a change of the case and leaving the tab cancel it,
   * and a newer click replaces it; its answer, or its failure, is taken only while it is still the one in flight.
   */
  const openCall = useRef<string | null>(null);
  const dropOpen = useCallback(() => {
    const id = openCall.current;
    openCall.current = null;
    if (id !== null) {
      void queryCancel([id]).catch((e: unknown) => {
        if (!isStale(e)) reportError(e);
      });
    }
  }, [reportError]);
  useEffect(() => dropOpen, [requestKey, countsEpoch, dropOpen]);
  /** A value's rows: the engine's chips for its key, over the filter the drawn stack was asked over. */
  const openValue = useCallback(
    async (row: StackRow) => {
      const d = drawnOf(runner.current());
      if (d === null || !drawnIsCurrent(runner.current())) return;
      const asked = d.request;
      dropOpen();
      const queryId = newQueryId();
      openCall.current = queryId;
      // Still wanted: the read is the one in flight, and the stack it was clicked in is drawn and is the case's as it is.
      const mine = () => {
        const now = runner.current();
        return mounted.current && openCall.current === queryId && drawnOf(now)?.id === d.id && drawnIsCurrent(now);
      };
      try {
        const chips = await stackOpenChips(asked.state, asked.by, row.key, `${slot}:open`, queryId);
        if (!mine()) return;
        openCall.current = null;
        openScoped(valueRowsTab(asked.state, chips));
      } catch (e) {
        if (!mine()) return;
        openCall.current = null;
        // A stale answer is not an error; a refusal is shown in the engine's words, anything else with its code.
        reportFailure(e, reportError);
      }
    },
    [runner, slot, openScoped, reportError, dropOpen],
  );

  // ---- drawing --------------------------------------------------------------------------------------------------------
  const run = runOf(life);
  const held = heldOf(life);
  const drawn = drawnOf(life);
  const current = drawnIsCurrent(life);
  const account = drawn?.account ?? null;
  const running = life.phase === "running";
  const refreshing = life.phase === "awaiting-summary" || (running && held !== null);

  let status: ReactNode = null;
  if (refreshing) {
    status = (
      <>
        {"the case changed: counting again…"}
        {" · "}
        <button type="button" className="link-button" onClick={cancel}>Cancel</button>
      </>
    );
  } else if (running) {
    status = (
      <>
        {run !== null && run.rows.length > 0 ? "reading more…" : "counting…"}
        {" · "}
        <button type="button" className="link-button" onClick={cancel}>Cancel</button>
      </>
    );
  } else if (life.phase === "stopped") {
    if (held !== null) status = "the case changed: counting again was stopped · the values are from before the change";
    else if (life.stale) status = "stopped · the case changed since: the values are from before the change";
    else status = drawn?.account === null ? "stopped before the stack was counted" : "stopped";
  }

  const rows = drawn?.rows ?? [];
  const maxCount = rows.reduce((m, r) => Math.max(m, r.count), 0);
  const time = (shown: string | null, semantics: TimeSemantics | null) =>
    shown === null ? "—" : `${displaySafe(shown)}${semantics !== null && semantics !== "utc" ? " ?tz" : ""}`;
  const shownBy = account?.by ?? drawn?.request.by ?? by;

  return (
    <div className="stack" ref={root} tabIndex={-1}>
      <div className="stack-head">
        <h2>Stack</h2>
        <span className="stack-tagline">{`count the values of a column, ${order === "rarest" ? "rarest" : "commonest"} first`}</span>
        {account !== null && (
          <span className="stack-counter">{`${plural(account.distinct, "value", "values")} · ${plural(account.rows_counted, "row", "rows")}`}</span>
        )}
      </div>

      <div className="stack-controls">
        <span className="stack-cols" role="group" aria-label="Stacked columns">
          {by.map((c) => (
            <span key={c} className="stack-col">
              {displaySafe(c)}
              <button
                type="button"
                className="chip-remove"
                aria-label={`Remove column ${displaySafe(c)}`}
                disabled={by.length === 1}
                onClick={() => setBy((cur) => cur.filter((x) => x !== c))}
              >
                ×
              </button>
            </span>
          ))}
          <select
            aria-label="Add column"
            className="stack-add"
            value=""
            disabled={by.length >= MAX_GROUP_BY}
            title={by.length >= MAX_GROUP_BY ? `A stack takes at most ${MAX_GROUP_BY} columns` : undefined}
            onChange={(e) => {
              const c = e.target.value;
              if (c !== "") setBy((cur) => (cur.includes(c) || cur.length >= MAX_GROUP_BY ? cur : [...cur, c]));
            }}
          >
            <option value="">+ column</option>
            {offered.map((c) => <option key={c.name} value={c.name}>{displaySafe(c.name)}</option>)}
          </select>
        </span>
        <select aria-label="Over" value={over} onChange={(e) => setOver(e.target.value === "all" ? "all" : "filter")}>
          <option value="filter">over: current filter</option>
          <option value="all">over: whole dataset</option>
        </select>
        <select aria-label="Order" value={order} onChange={(e) => setOrder(e.target.value === "commonest" ? "commonest" : "rarest")}>
          {ORDERS.map(([o, label]) => <option key={o} value={o}>{label}</option>)}
        </select>
        <button type="button" disabled={busy} onClick={() => void saveStack()}>Save stack</button>
        <button
          type="button"
          disabled={exportJob != null || !current}
          title={current ? undefined : STALE_VALUES}
          onClick={() => void exportCsv()}
        >
          Export CSV
        </button>
        <button type="button" onClick={() => void openAsSql()}>Open as SQL</button>
      </div>

      {over === "filter" && (
        hasFilter ? (
          <ul className="stack-over" aria-label="Current filter">
            {filtered.search.text !== "" && <li className="stack-over-chip">{`search: ${displaySafe(filtered.search.text)}`}</li>}
            {filtered.hosts.length > 0 && <li className="stack-over-chip">{`hosts: ${filtered.hosts.map((h) => displaySafe(h)).join(", ")}`}</li>}
            {filtered.chips.map((c) => (
              <li key={c.id} className={c.enabled ? "stack-over-chip" : "stack-over-chip stack-over-off"}>
                {displaySafe(c.label)}
                {!c.enabled && " (off)"}
              </li>
            ))}
          </ul>
        ) : (
          <p className="stack-note">The grid had no filter when K was pressed: the stack counts every row.</p>
        )
      )}

      {note !== null && (
        <p className={note.error ? "stack-note stack-error" : "stack-note"} role={note.error ? "alert" : "status"} aria-label="Stack action">
          {displaySafe(note.text)}
        </p>
      )}
      {drawn?.error != null && <p role="alert" className="stack-error">{displaySafe(drawn.error)}</p>}

      <div className="stack-panel">
        <table className="stack-table" aria-label="Stack">
          <thead>
            <tr>
              <th className="stack-glyph" aria-label="Mark" />
              {shownBy.map((c) => <th key={c}>{displaySafe(c)}</th>)}
              <th className="stack-num">{`Count ${order === "rarest" ? "↑" : "↓"}`}</th>
              <th>Hosts</th>
              <th>First seen</th>
              <th>Last seen</th>
              <th className="stack-bar" aria-label="Count bar" />
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => {
              const mark = mostSevere(r.marks);
              const oneOfMany = r.hosts === 1 && (account?.hosts_total ?? 0) > 1;
              return (
                <tr key={r.key}>
                  <td className="stack-glyph"><MarkGlyph mark={mark} /></td>
                  {r.values.map((v, i) => (
                    <td key={i} className="stack-value">
                      <button
                        type="button"
                        className="link-button stack-open"
                        aria-label={valueName(v, r.kinds[i])}
                        disabled={!current}
                        title={current ? "open its rows" : STALE_VALUES}
                        onClick={() => void openValue(r)}
                      >
                        <Value value={v} kind={r.kinds[i]} />
                      </button>
                    </td>
                  ))}
                  <td className="stack-num">{fmt(r.count)}</td>
                  <td className="stack-hosts">
                    {account === null || account.hosts_total === 0 ? (
                      "—"
                    ) : (
                      <span className={oneOfMany ? "stack-one-host" : undefined}>{`${fmt(r.hosts)} of ${fmt(account.hosts_total)}`}</span>
                    )}
                  </td>
                  <td className="stack-time">{time(r.first_shown, account?.time_semantics ?? null)}</td>
                  <td className="stack-time">{time(r.last_shown, account?.time_semantics ?? null)}</td>
                  <td className="stack-bar">
                    <span className="stack-bar-fill" style={{ width: `${maxCount > 0 ? (r.count / maxCount) * 100 : 0}%` }} />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
        <p className="stack-footer" role="status" aria-label="Stack status">{status}</p>
        {account !== null && (
          <p className="stack-footer">
            {account.truncated
              ? <>
                  {`showing ${fmt(rows.length)} of ${plural(account.distinct, "value", "values")}: the stack is truncated · `}
                  <button type="button" className="link-button" disabled={life.phase !== "done"} onClick={more}>Show more</button>
                  {" · "}
                </>
              : null}
            {"click a value to open its rows · the mark column shows values that already carry a mark"}
            {account.cells_clipped && " · some values were cut at the engine's cap; a click still opens exactly their rows"}
          </p>
        )}
      </div>

      <section className="stack-ready" aria-label="Ready-made stacks">
        <h3>Ready-made stacks <span className="stack-faint">the Takajo stacks as saved queries, across all hosts</span></h3>
        <div className="stack-ready-list">
          {readyMade.map((q) => (
            <button key={q.key} type="button" onClick={() => openSql?.({ text: q.sql, run: false })}>
              {displaySafe(q.title)}
            </button>
          ))}
        </div>
        {starter?.error !== undefined && <p role="alert" className="stack-error">{displaySafe(messageOf(starter.error))}</p>}
      </section>
    </div>
  );
}
