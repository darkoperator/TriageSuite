// The body: only the rows the virtualiser says are near the viewport exist in the DOM. A row whose block has not
// arrived yet is drawn empty. Cells show `display ?? text` through `displaySafe`; nothing from a cell is ever markup,
// a class name or a style.
import type { Virtualizer } from "@tanstack/react-virtual";
import type { MouseEvent, ReactNode } from "react";
import type { ColourRule } from "../contract/generated/ColourRule";
import type { GridCell } from "../contract/generated/GridCell";
import { displaySafe } from "../text";
import MarkGlyph from "../records/MarkGlyph";
import { isTimeOnly, TimeOnly } from "../records/TraceMarks";
import { CHECK_WIDTH, RowCheck } from "./Checkboxes";
import { MARK_WIDTH } from "./GridHeader";
import { cellRuleClass, rowRuleClass } from "./ruleClasses";
import type { GridRow } from "./useGridData";

export interface GridBodyProps {
  /** The rows are of a relation of traces (`isTrace`); never those of a SQL result. */
  trace?: boolean;
  virtualizer: Virtualizer<HTMLDivElement, Element>;
  rowAt(index: number): GridRow | null;
  widths: number[];
  /** Per visible column: its index in the page's cells (columns are drawn in layout order, pages hold catalog order). */
  cellIdx: number[];
  /** Per visible column: the `left` offset of a pinned column, else null. */
  pinLeft: (number | null)[];
  /** Per visible column: its name, to find the cells a cell-scope rule tints. */
  colNames: string[];
  /** The rules the page was asked with, and per rule the columns its conditions name. `GridRow.rule` indexes both. */
  rules: ColourRule[];
  ruleColumns: string[][];
  width: number;
  rowHeight: number;
  isSelected(index: number): boolean;
  focus: { row: number; col: number } | null;
  onCellClick(e: MouseEvent, index: number, col: number): void;
  onCellContextMenu(e: MouseEvent, index: number, col: number): void;
  /** A row's checkbox was clicked (shift held or not). Without it there is no checkbox column (the SQL result grid). */
  onCheck?(e: MouseEvent, index: number): void;
}

/** A cell's text; `timeOnly` (`isTimeOnly`) draws the mark in its place, and the cell keeps its stored value. */
export function CellText({ cell, timeOnly = false }: { cell: GridCell; timeOnly?: boolean }): ReactNode {
  const text = timeOnly ? <TimeOnly /> : displaySafe(cell.display ?? cell.text ?? "");
  // An IOC cell is underlined in the accent, and a highlighted one (`hl`, ruling Q10) outlined in it (grid.css). Never a
  // mark colour: those are reserved for marks.
  const cls = ["cell-text", cell.failed ? "cell-failed" : "", cell.ioc ? "cell-ioc" : "", cell.hl ? "cell-hl" : ""].filter(Boolean).join(" ");
  return (
    <span className={cls} title={cell.failed ? "did not convert" : undefined} data-clipped={cell.clipped ? "true" : undefined}>
      {text}
      {cell.clipped ? "…" : ""}
    </span>
  );
}

export default function GridBody(p: GridBodyProps): ReactNode {
  const { onCheck } = p;
  // The fixed columns before the relation's: the checkbox column when shown, then the mark column.
  const fixed = onCheck ? 2 : 1;
  return (
    <div className="grid-body" style={{ height: p.virtualizer.getTotalSize(), width: p.width }}>
      {p.virtualizer.getVirtualItems().map((v) => {
        const row = p.rowAt(v.index);
        const isSelected = row !== null && p.isSelected(v.index);
        // The matched rule's colour is one of a fixed set of classes (`ruleClasses.ts`); nothing from the row picks it.
        const rule = row && row.rule !== null ? p.rules[row.rule] : undefined;
        const tinted = rule && rule.scope === "cell" ? new Set(p.ruleColumns[row!.rule!] ?? []) : null;
        const classes = [
          "grid-row", v.index % 2 === 1 ? "row-odd" : "", isSelected ? "row-selected" : "", row?.hit ? "row-hit" : "", rowRuleClass(rule),
        ];
        return (
          <div
            key={v.index}
            role="row"
            data-row-index={v.index}
            aria-rowindex={v.index + 2}
            aria-selected={row ? isSelected : undefined}
            className={classes.filter(Boolean).join(" ")}
            style={{ height: p.rowHeight, transform: `translateY(${v.start}px)`, width: p.width }}
          >
            {onCheck && <RowCheck checked={isSelected} onCheck={(e) => row && onCheck(e, v.index)} />}
            {/* eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/interactive-supports-focus -- the grid (Grid.tsx) holds focus and moves the focused cell with the arrow keys; a cell is not a tab stop */}
            <div
              role="gridcell"
              aria-colindex={fixed}
              className="cell cell-mark"
              style={{ width: MARK_WIDTH, left: onCheck ? CHECK_WIDTH : undefined }}
              onClick={(e) => row && p.onCellClick(e, v.index, p.focus?.col ?? 0)}
            >
              <MarkGlyph mark={row?.mark} />
            </div>
            {p.widths.map((w, c) => {
              const cell = p.cellIdx[c] >= 0 ? row?.cells[p.cellIdx[c]] : undefined;
              const left = p.pinLeft[c];
              const focused = p.focus !== null && p.focus.row === v.index && p.focus.col === c;
              return (
                // eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/interactive-supports-focus -- the grid (Grid.tsx) holds focus and moves the focused cell with the arrow keys; a cell is not a tab stop
                <div
                  key={c}
                  role="gridcell"
                  aria-colindex={c + fixed + 1}
                  className={[left === null ? "cell" : "cell cell-pinned", tinted?.has(p.colNames[c]) ? cellRuleClass(rule) : ""].filter(Boolean).join(" ")}
                  data-pinned={left === null ? undefined : "true"}
                  data-focused={focused ? "true" : undefined}
                  style={{ width: w, left: left ?? undefined }}
                  onClick={(e) => row && p.onCellClick(e, v.index, c)}
                  onContextMenu={(e) => row && p.onCellContextMenu(e, v.index, c)}
                >
                  {cell && <CellText cell={cell} timeOnly={isTimeOnly(p.trace === true, p.colNames[c], cell.text)} />}
                </div>
              );
            })}
          </div>
        );
      })}
    </div>
  );
}
