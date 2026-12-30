// A merged tab: the rows of every dataset around one row (`merged_page` over `MergedSource::Around`), newest listing
// first as the engine orders them. Columns: mark, time (the zone's `display_time`, or the written value with a `?tz`
// badge), host, dataset, summary, and an *open* link that shows the row in its dataset's tab. The left pane's worklists
// (every row with a mark) are merged tabs too. A trace's row says "from a trace" beside its dataset: the event it was
// read from may be in the list too.
//
// A row's checkbox selects it (Shift adds the range from the last one clicked, keeping the rest), and the header's box
// selects every listed row. The tab keeps its own set of checked row ids (`selection.ts` holds ranges of indexes, which
// a list that grows and re-reads does not suit); its helpers (`selectAll`, `allState`, `addRange`) are used at the
// boundary, on the listed rows' indexes. With two rows or more, the selection bar lies over the header row (the tab has no
// chip row), so nothing below it moves. It starts right of the checkbox column, so the header's select-all stays in view
// and in reach; the header cells it covers are inert meanwhile. Esc clears the checks, in the table or on the bar, and
// after a bar action focus goes back to the table. The tab has no context menu.
// The row keys (S, U, M, T, N, A: `useRowActions`) act on the checked rows that are still
// listed, by their row ids, so a re-read after a write keeps what is checked. M shows its entry in the right pane.
//
// A find's list leaves out the datasets found in too many rows (`left_out`, the same on every page): each is named over
// the table, in the engine's words.
//
// One read per page, on slot `tab:<id>:merged:<offset>`; a read belongs to a key (zone and case generation) and is drawn
// only while that key is current. A new key reads again as many pages as the list held. Reads pause while the tab is hidden.
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type MouseEvent, type ReactNode } from "react";
import { isCmdError, mergedPage, newQueryId, queryCancel } from "../api";
import type { MergedView } from "../contract/generated/MergedView";
import EntryEditor from "../records/EntryEditor";
import MarkGlyph from "../records/MarkGlyph";
import { FromTrace, summaryIsTimeOnly, TimeOnly } from "../records/TraceMarks";
import { tooManyRows } from "../records/outcomes";
import { useRowActions, type RowSource } from "../records/useRowActions";
import { isTypingTarget } from "../shell/keys";
import { useShell } from "../shell/context";
import SelectionBar, { MIN_ROWS } from "./SelectionBar";
import { addRange, allStateOf, indices, MAX_ACTION_ROWS, selectAll, selectAllBlock, type Selection } from "./selection";
import type { Tab } from "../shell/tabs";
import { displaySafe } from "../text";
import LeftOut from "../find/LeftOut";
import "./merged.css";

const PAGE = 200;

interface Loaded {
  key: string;
  items: MergedView[];
  truncated: boolean;
  leftOut: string[];
}

// A row box acts on `click` (it carries the Shift key); React wants an `onChange` on a controlled box.
const noop = () => {};

const obsolete = (e: unknown) => isCmdError(e) && (e.code === "superseded" || e.code === "interrupted" || e.code === "no_case");

export function MergedTab({ tab, active }: { tab: Tab; active: boolean }): ReactNode {
  const { summary, change, openRow, reportError, reportNote, setRightPane } = useShell();
  const source = tab.merged?.source;
  const key = `${summary.display_zone}|${change.generation}`;
  const [loaded, setLoaded] = useState<Loaded | null>(null);
  const [more, setMore] = useState(false);
  const keyRef = useRef(key);
  const inFlight = useRef(new Set<string>());
  useEffect(() => {
    keyRef.current = key;
  });

  /** Reads one page for `forKey`; the answer is dropped when the key moved on, and its id is cancelled by whoever leaves. */
  const read = useCallback(
    async (forKey: string, offset: number): Promise<Loaded | null> => {
      if (!source) return null;
      const id = newQueryId();
      inFlight.current.add(id);
      try {
        const page = await mergedPage(source, PAGE, offset, summary.display_zone, `tab:${tab.id}:merged:${offset}`, id);
        return keyRef.current === forKey ? { key: forKey, items: page.items, truncated: page.truncated, leftOut: page.left_out } : null;
      } catch (e) {
        if (keyRef.current === forKey && !obsolete(e)) reportError(e);
        return null;
      } finally {
        inFlight.current.delete(id);
      }
    },
    [source, summary.display_zone, tab.id, reportError],
  );

  // How many rows the list holds, so a re-read (a write's `case-changed`, a zone) reads as many pages again: rows the
  // analyst loaded with *Load more*, and checked, stay listed and stay checked.
  const heldRows = useRef(0);
  useEffect(() => {
    if (loaded) heldRows.current = loaded.items.length;
  }, [loaded]);
  useEffect(() => {
    if (!active) return;
    let live = true;
    const ids = inFlight.current;
    const want = heldRows.current;
    void (async () => {
      let acc = await read(key, 0);
      while (live && acc && acc.truncated && acc.items.length < want) {
        const next = await read(key, acc.items.length);
        if (!next) return;
        acc = { key, items: [...acc.items, ...next.items], truncated: next.truncated, leftOut: next.leftOut };
      }
      if (live && acc) setLoaded(acc);
    })();
    return () => {
      live = false;
      if (ids.size > 0) void queryCancel([...ids]).catch(() => {});
    };
  }, [active, key, read]);

  const current = loaded?.key === key ? loaded : null;
  const loadMore = async () => {
    if (!current || more) return;
    setMore(true);
    const next = await read(key, current.items.length);
    setMore(false);
    if (next) setLoaded((l) => (l && l.key === key ? { key, items: [...l.items, ...next.items], truncated: next.truncated, leftOut: next.leftOut } : l));
  };

  // ---- checked rows and the row keys -------------------------------------------------------------------------------
  const [checked, setChecked] = useState<ReadonlySet<number>>(() => new Set());
  const listedRef = useRef<MergedView[]>([]);
  const checkedRef = useRef(checked);
  useEffect(() => {
    listedRef.current = current?.items ?? [];
    checkedRef.current = checked;
  });
  const toggleRow = (rowId: number) =>
    setChecked((c) => {
      const next = new Set(c);
      if (!next.delete(rowId)) next.add(rowId);
      return next;
    });
  /** The checked rows still listed, in list order. */
  const checkedIds = () => listedRef.current.map((v) => v.row.row_id).filter((id) => checkedRef.current.has(id));
  const rowSource: RowSource = {
    rows: async () => {
      const ids = checkedIds();
      if (ids.length > MAX_ACTION_ROWS) return { refused: tooManyRows(ids.length) };
      return ids.length === 0 ? null : ids;
    },
    noteRow: () => {
      const ids = checkedIds();
      return ids.length === 1 ? ids[0] : null;
    },
  };
  const [entry, setEntry] = useState<number | null>(null);
  const actions = useRowActions(rowSource, { report: reportError, note: reportNote, onEntry: setEntry, enabled: active });
  // What M made (or A attached to), in the entry editor with the candidates found in its evidence.
  const entryNode = useMemo(
    () => (entry === null ? null : <EntryEditor key={entry} entryId={entry} slot={`tab:${tab.id}:entry`} candidates />),
    [entry, tab.id],
  );
  useEffect(() => {
    if (!active || entryNode === null) return;
    setRightPane(entryNode);
    return () => setRightPane(null);
  }, [active, entryNode, setRightPane]);
  const anchorRef = useRef<number | null>(null);
  const onCheck = (e: MouseEvent, rowId: number) => {
    const listed = listedRef.current;
    const at = listed.findIndex((v) => v.row.row_id === rowId);
    const from = listed.findIndex((v) => v.row.row_id === anchorRef.current);
    if (e.shiftKey && at >= 0 && from >= 0) {
      const range: Selection = addRange({ ranges: [], anchor: null, ids: null, anchorId: null }, from, at);
      setChecked((c) => new Set([...c, ...[...indices(range)].map((i) => listed[i].row.row_id)]));
    } else toggleRow(rowId);
    anchorRef.current = rowId;
  };

  // The header's select-all over every listed row; past `MAX_ACTION_ROWS`, or while the list is truncated, it is disabled.
  const listed = current?.items ?? [];
  const every = selectAll(listed.length);
  const selectedCount = listed.reduce((n, v) => n + (checked.has(v.row.row_id) ? 1 : 0), 0);
  const state = allStateOf(selectedCount, listed.length);
  const disabled = selectAllBlock(listed.length, current?.truncated ?? false);
  const toggleAll = () => {
    if (state === "all" || every === null || disabled !== null) setChecked(new Set());
    else setChecked(new Set([...indices(every)].map((i) => listed[i].row.row_id)));
    anchorRef.current = null;
  };
  const allBox = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (allBox.current) allBox.current.indeterminate = state === "some";
  }, [state]);
  // The bar covers the header right of the checkbox column: the cells it covers are inert meanwhile (React 18 has no
  // `inert` prop), and the bar starts where the select-all cell ends, measured, so that cell stays clickable.
  const head = useRef<HTMLTableSectionElement>(null);
  const barBox = useRef<HTMLDivElement>(null);
  const table = useRef<HTMLTableElement>(null);
  const covered = selectedCount >= MIN_ROWS;
  useLayoutEffect(() => {
    const cells = [...(head.current?.querySelectorAll("th") ?? [])];
    cells.slice(1).forEach((th) => (covered ? th.setAttribute("inert", "") : th.removeAttribute("inert")));
    const width = cells[0]?.getBoundingClientRect().width ?? 0;
    if (covered && width > 0) barBox.current?.style.setProperty("--merged-check-w", `${width}px`);
  }, [covered]);
  const clearChecks = () => {
    setChecked(new Set());
    anchorRef.current = null;
  };

  const onKeyDown = (e: KeyboardEvent<HTMLTableElement>) => {
    if (actions.onKey(e)) return;
    // Esc empties the checks (a text field has its own Esc, a menu or a dialog is not inside the table).
    if (e.key === "Escape" && !isTypingTarget(e.target) && checkedRef.current.size > 0) {
      e.preventDefault();
      e.stopPropagation();
      clearChecks();
    }
  };

  if (!source) return <p className="pane-empty">Nothing to list.</p>;
  return (
    <div className="merged">
      {covered && (
        <div ref={barBox} className="merged-bar">
          <SelectionBar count={selectedCount} onRun={actions.run} onClearSelection={clearChecks} returnFocus={() => table.current?.focus()} />
        </div>
      )}
      <LeftOut label="Left out of all hits" relations={current?.leftOut ?? []} />
      {/* Focusable (not in the tab order), so focus can come back here from the bar and the row keys still work. */}
      <table ref={table} className="merged-table" tabIndex={-1} onKeyDown={onKeyDown}>
        <thead ref={head}>
          <tr>
            <th aria-label="Select" className="merged-mark" title={disabled ?? undefined}>
              <input
                ref={allBox}
                type="checkbox"
                aria-label="Select all"
                title={disabled ?? undefined}
                checked={state === "all"}
                disabled={disabled !== null}
                onChange={toggleAll}
              />
            </th>
            <th aria-label="Mark" className="merged-mark" />
            <th>Time</th>
            <th>Host</th>
            <th>Dataset</th>
            <th>Summary</th>
            <th aria-label="Open" />
          </tr>
        </thead>
        <tbody>
          {(current?.items ?? []).map(({ row, display_time }) => (
            <tr key={row.row_id}>
              <td className="merged-mark">
                <input
                  type="checkbox"
                  aria-label={`Select row ${row.row_id}`}
                  data-row-id={row.row_id}
                  checked={checked.has(row.row_id)}
                  onClick={(e) => onCheck(e, row.row_id)}
                  onChange={noop}
                />
              </td>
              <td className="merged-mark"><MarkGlyph mark={row.mark} /></td>
              <td className="merged-time">
                {display_time !== null ? (
                  displaySafe(display_time)
                ) : row.time !== null ? (
                  <>
                    {displaySafe(row.time)}
                    <span className="badge" title="Shown as written: its zone is not known">?tz</span>
                  </>
                ) : null}
              </td>
              <td>{row.host !== null && displaySafe(row.host)}</td>
              <td>
                {displaySafe(row.relation)}
                {row.derived && <> <FromTrace /></>}
                {/* The summary, which ends with it, is cut to the width of its column. */}
                {summaryIsTimeOnly(row.derived, row.summary) && <> <TimeOnly /></>}
              </td>
              <td className="merged-summary">{displaySafe(row.summary)}</td>
              <td>
                <button type="button" className="merged-open" onClick={() => openRow?.(row.relation, row.row_id)}>open</button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {current === null && <p className="pane-empty">Loading…</p>}
      {current !== null && current.items.length === 0 && <p className="pane-empty">No rows in this window.</p>}
      {current?.truncated && (
        <button type="button" className="merged-more" disabled={more} onClick={() => void loadMore()}>
          Load more
        </button>
      )}
      {actions.dialog}
    </div>
  );
}
