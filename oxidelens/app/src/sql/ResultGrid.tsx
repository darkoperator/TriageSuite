// A SQL result, drawn with the grid's body (`grid/GridBody.tsx`): the same rows, cells and selection look as a dataset
// tab, read-only. There is no sort, filter or column menu: the result is the query's, in its order. Rows are selected by
// step 3's rules (`grid/selection.ts`: click, Shift+click, Ctrl+click, ↑ ↓); the keys the grid does not handle itself
// go to `onKey` (the tab's X, S, U and M). Every cell is text through `displaySafe` (`CellText`); a column name too.
import { useVirtualizer } from "@tanstack/react-virtual";
import { useEffect, useMemo, useRef, useState, type CSSProperties, type KeyboardEvent, type MouseEvent, type ReactNode } from "react";
import type { GridCell } from "../contract/generated/GridCell";
import type { TimeSemantics } from "../contract/generated/TimeSemantics";
import GridBody from "../grid/GridBody";
import { MARK_WIDTH } from "../grid/GridHeader";
import { measureText } from "../grid/measure";
import { contains, selectOnly, selectRange, toggle, type Selection } from "../grid/selection";
import type { GridRow } from "../grid/useGridData";
import { displaySafe } from "../text";
import { rowHeightFor } from "../theme/appearance";
import "../grid/grid.css";

/** How many rows a column's width is measured over, and its bounds. */
const MEASURED_ROWS = 50;
const MIN_WIDTH = 60;
const MAX_WIDTH = 420;

/**
 * A cell as the engine gave it. A time whose zone is not known (the engine's `unknown`: a TIMESTAMP holds no zone) is
 * shown as typed with "?tz" after it, as every zone-unknown time is (ruling R-F1); an instant is the engine's UTC text.
 */
const cellOf = (text: string | null, semantics: TimeSemantics | null): GridCell => ({
  text, display: text !== null && semantics !== null && semantics !== "utc" ? `${text} ?tz` : null, failed: false, clipped: false, ioc: false, hl: false,
});
/** Whether a column's times are not known to be UTC: its header says so. */
const zoneUnknown = (semantics: TimeSemantics | null | undefined) => semantics != null && semantics !== "utc";

export interface ResultGridProps {
  columns: string[];
  /** Each column's times as the engine says (`SqlResult.time_semantics`). */
  timeSemantics: ReadonlyArray<TimeSemantics | null>;
  rows: ReadonlyArray<ReadonlyArray<string | null>>;
  fontSize: number;
  selection: Selection;
  onSelect(sel: Selection): void;
  /** A key the grid does not handle itself; return true when it was taken. */
  onKey(e: KeyboardEvent): boolean;
}

export default function ResultGrid({ columns, timeSemantics, rows, fontSize, selection, onSelect, onKey }: ResultGridProps): ReactNode {
  const scrollRef = useRef<HTMLDivElement>(null);
  const gridRef = useRef<HTMLDivElement>(null);
  const rowHeight = rowHeightFor(fontSize);
  const gridRows = useMemo<GridRow[]>(
    () => rows.map((cells, i) => ({ id: i, mark: null, cells: cells.map((t, c) => cellOf(t, timeSemantics[c] ?? null)), rule: null, hit: false })),
    [rows, timeSemantics],
  );
  // Each column as wide as its name or its widest of the first rows, within bounds; measured, never read from the data.
  const widths = useMemo(
    () =>
      columns.map((name, c) => {
        let w = measureText(zoneUnknown(timeSemantics[c]) ? `${name} ?tz` : name, "ui", fontSize);
        for (const r of gridRows.slice(0, MEASURED_ROWS)) {
          const cell = r.cells[c];
          w = Math.max(w, measureText(cell?.display ?? cell?.text ?? "", "cell", fontSize));
        }
        return Math.round(Math.min(MAX_WIDTH, Math.max(MIN_WIDTH, w + 24)));
      }),
    [columns, gridRows, timeSemantics, fontSize],
  );
  const width = MARK_WIDTH + widths.reduce((a, b) => a + b, 0);
  const cellIdx = useMemo(() => columns.map((_, i) => i), [columns]);
  const pinLeft = useMemo(() => columns.map(() => null), [columns]);

  // TanStack Virtual's functions are not memoizable; the result reads them only while it renders, as the grid does.
  // eslint-disable-next-line react-hooks/incompatible-library
  const virtualizer = useVirtualizer({
    count: gridRows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => rowHeight,
    overscan: 12,
  });
  const measureRows = virtualizer.measure;
  useEffect(() => {
    measureRows();
  }, [rowHeight, measureRows]);

  // The focused cell is the selection's anchor row (the last one picked), in the column last clicked.
  const [focusCol, setFocusCol] = useState(0);
  const focus = selection.anchor === null ? null : { row: selection.anchor, col: focusCol };

  const onCellClick = (e: MouseEvent, index: number, col: number) => {
    setFocusCol(col);
    gridRef.current?.focus();
    if (e.shiftKey) onSelect(selectRange(selection, index));
    else if (e.ctrlKey || e.metaKey) onSelect(toggle(selection, index));
    else onSelect(selectOnly(index));
  };

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if ((e.key === "ArrowDown" || e.key === "ArrowUp") && !e.ctrlKey && !e.altKey && !e.metaKey && gridRows.length > 0) {
      e.preventDefault();
      const from = selection.anchor ?? -1;
      const to = Math.max(0, Math.min(gridRows.length - 1, from + (e.key === "ArrowDown" ? 1 : -1)));
      onSelect(e.shiftKey ? selectRange(selection, to) : selectOnly(to));
      virtualizer.scrollToIndex(to);
      return;
    }
    onKey(e);
  };

  return (
    <div className="grid sql-grid" style={{ "--cell-size": `${fontSize}px` } as CSSProperties}>
      <div ref={scrollRef} className="grid-scroll">
        <div
          ref={gridRef}
          role="grid"
          aria-label="SQL result"
          aria-readonly="true"
          aria-multiselectable="true"
          aria-rowcount={gridRows.length + 1}
          aria-colcount={columns.length + 1}
          tabIndex={0}
          className="grid-inner"
          onKeyDown={onKeyDown}
          style={{ width }}
        >
          <div className="grid-header" role="row" style={{ width }}>
            <div role="columnheader" aria-colindex={1} aria-label="Mark" className="hcell hcell-mark" style={{ width: MARK_WIDTH }} />
            {columns.map((name, i) => (
              <div key={i} role="columnheader" aria-colindex={i + 2} className="hcell sql-hcell" style={{ width: widths[i] }}>
                <span className="col-name">{displaySafe(name)}</span>
                {zoneUnknown(timeSemantics[i]) && (
                  <span className="sql-tz" title="a TIMESTAMP holds no zone: shown as typed">
                    {" ?tz"}
                  </span>
                )}
              </div>
            ))}
          </div>
          <GridBody
            virtualizer={virtualizer}
            rowAt={(i) => gridRows[i] ?? null}
            widths={widths}
            cellIdx={cellIdx}
            pinLeft={pinLeft}
            colNames={columns}
            rules={[]}
            ruleColumns={[]}
            width={width}
            rowHeight={rowHeight}
            isSelected={(i) => contains(selection, i)}
            focus={focus}
            onCellClick={onCellClick}
            onCellContextMenu={() => {}}
          />
        </div>
      </div>
    </div>
  );
}
