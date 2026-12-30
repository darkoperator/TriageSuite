// The body of a grouped grid: the same virtual list as the flat body, but each row is one of the flattened tree's items
// (see `groupTree.ts`): a group header (key, count, first and last time in the zone, suspicious count), a data row of an
// expanded leaf group, a "more" row or a status row. Text from the case goes through `displaySafe`; the indent is a
// number from the item's depth, never a value from the data.
import type { Virtualizer } from "@tanstack/react-virtual";
import type { ReactNode } from "react";
import { displaySafe } from "../text";
import { CellText } from "./GridBody";
import MarkGlyph from "../records/MarkGlyph";
import { isTimeOnly, TIME_ONLY_WORDS, TimeOnly } from "../records/TraceMarks";
import { MARK_WIDTH } from "./GridHeader";
import { MARK_COLUMN } from "./chips";
import { GROUP_PAGE, type Item, type Key } from "./groupTree";

const fmt = (n: number) => n.toLocaleString("en-US");
const INDENT = 16;

/** How a group's key reads: an empty cell is `(empty)` (no mark is `(no mark)`), a cut key ends in an ellipsis. */
export function keyText(column: string, key: string | null, clipped: boolean): string {
  if (key === null || key === "") return column === MARK_COLUMN ? "(no mark)" : "(empty)";
  return displaySafe(key) + (clipped ? "…" : "");
}

export interface GroupBodyProps {
  /** The rows are of a relation of traces (`isTrace`). */
  trace: boolean;
  virtualizer: Virtualizer<HTMLDivElement, Element>;
  items: readonly Item[];
  by: readonly string[];
  /** The visible columns, in the order drawn, their widths and pinned offsets. */
  names: readonly string[];
  widths: readonly number[];
  pinLeft: readonly (number | null)[];
  width: number;
  rowHeight: number;
  /** The focused data row (by row id) and column; the grid moves it with the arrows and the row keys act on it. */
  focus: { rowId: number; col: number } | null;
  onRowClick(rowId: number, col: number): void;
  onToggle(path: Key[]): void;
  onOpen(path: Key[]): void;
  onMore(kind: "groups" | "rows", path: Key[]): void;
}

export default function GroupBody(p: GroupBodyProps): ReactNode {
  return (
    <div className="grid-body" style={{ height: p.virtualizer.getTotalSize(), width: p.width }}>
      {p.virtualizer.getVirtualItems().map((v) => {
        const item = p.items[v.index];
        if (!item) return null;
        const style = { height: p.rowHeight, transform: `translateY(${v.start}px)`, width: p.width };
        const odd = v.index % 2 === 1 ? " row-odd" : "";
        const indent = { paddingLeft: 8 + item.depth * INDENT };
        switch (item.kind) {
          case "group": {
            const g = item.group;
            const column = p.by[item.depth] ?? "";
            const name = column === MARK_COLUMN ? "Mark" : column;
            const timeOnly = isTimeOnly(p.trace, column, g.key);
            const key = keyText(column, g.key, g.key_clipped);
            return (
              // eslint-disable-next-line jsx-a11y/interactive-supports-focus -- known gap: opening a group as a tab is double-click only; the toggle button inside is the row's keyboard control
              <div
                key={item.id}
                role="row"
                data-kind="group"
                data-depth={item.depth}
                aria-level={item.depth + 1}
                aria-expanded={item.open}
                className={`grid-row group-row${odd}`}
                style={style}
                onDoubleClick={() => p.onOpen(item.path)}
              >
                <div role="gridcell" className="group-cell" style={{ ...indent, width: p.width }}>
                  <button
                    type="button"
                    className="group-toggle"
                    aria-expanded={item.open}
                    aria-label={`${item.open ? "Collapse" : "Expand"} ${displaySafe(name)} ${timeOnly ? TIME_ONLY_WORDS : key}`}
                    onClick={() => p.onToggle(item.path)}
                  >
                    {item.open ? "▾" : "▸"}
                  </button>
                  <span className="group-col">{displaySafe(name)}</span>
                  <span className="group-value" title={g.key_clipped ? "The key is cut here; the whole key is used to open the group" : undefined}>
                    {timeOnly ? <TimeOnly /> : key}
                  </span>
                  <span className="group-count">{`${fmt(g.count)} ${g.count === 1 ? "row" : "rows"}`}</span>
                  {g.first !== null && (
                    <span className="group-span">
                      {displaySafe(g.first)}
                      {g.last !== null && g.last !== g.first ? ` – ${displaySafe(g.last)}` : ""}
                    </span>
                  )}
                  {g.suspicious > 0 && <span className="group-suspicious">{`${fmt(g.suspicious)} suspicious`}</span>}
                </div>
              </div>
            );
          }
          case "row": {
            const mark = item.page.marks[item.k] ?? null;
            const cells = item.page.cells[item.k];
            const rowId = item.page.row_ids[item.k];
            const focused = p.focus !== null && p.focus.rowId === rowId;
            return (
              <div
                key={item.id}
                role="row"
                data-kind="row"
                data-depth={item.depth}
                data-row-id={rowId}
                aria-selected={focused}
                className={`grid-row${odd}${focused ? " row-selected" : ""}`}
                style={style}
              >
                <div role="gridcell" className="cell cell-mark" style={{ width: MARK_WIDTH }}>
                  <MarkGlyph mark={mark} />
                </div>
                {p.widths.map((w, c) => {
                  const at = item.page.columns.findIndex((col) => col.name === p.names[c]);
                  const cell = at >= 0 ? cells[at] : undefined;
                  const left = p.pinLeft[c];
                  return (
                    // eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/interactive-supports-focus -- the grid (Grid.tsx) holds focus and moves the focused row and cell with the arrow keys; a cell is not a tab stop
                    <div
                      key={c}
                      role="gridcell"
                      className={left === null ? "cell" : "cell cell-pinned"}
                      data-focused={focused && p.focus?.col === c ? "true" : undefined}
                      style={{ width: w, left: left ?? undefined }}
                      onClick={() => p.onRowClick(rowId, c)}
                    >
                      {cell && <CellText cell={cell} timeOnly={isTimeOnly(p.trace, p.names[c], cell.text)} />}
                    </div>
                  );
                })}
              </div>
            );
          }
          case "more-groups":
          case "more-rows": {
            const groups = item.kind === "more-groups";
            return (
              <div key={item.id} role="row" data-kind="more" className={`grid-row${odd}`} style={style}>
                <div role="gridcell" className="group-cell" style={{ ...indent, width: p.width }}>
                  <button
                    type="button"
                    className="group-more"
                    disabled={item.busy}
                    onClick={() => p.onMore(groups ? "groups" : "rows", item.path)}
                  >
                    {item.busy ? "loading…" : `… more ${groups ? "groups" : "rows"} (next ${GROUP_PAGE})`}
                  </button>
                </div>
              </div>
            );
          }
          case "status":
            return (
              <div key={item.id} role="row" data-kind="status" className={`grid-row${odd}`} style={style}>
                <div role="gridcell" className="group-cell group-status" style={{ ...indent, width: p.width }}>
                  {displaySafe(item.text)}
                </div>
              </div>
            );
        }
      })}
    </div>
  );
}
