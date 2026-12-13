// The checkbox column of the flat list: a box per row and the header's select-all. They read and write the grid's one
// `Selection` (`selection.ts`); there is no second set of checked rows. The column is fixed: it is not one of the
// relation's columns, so it has no menu, no sort, no filter and no place in the column manager or a copy.
//
// Neither takes the grid's keyboard focus from a click: a row's box is not focusable (a click on it focuses the grid, as a
// click on a cell does), and the header box keeps focus where it was on a pointer press, so the grid's keys go on working.
// The header box is still a tab stop for the keyboard; the grid ignores keys typed in an input.
import { useEffect, useRef, type MouseEvent, type ReactNode } from "react";

export const CHECK_WIDTH = 28;

export interface SelectAllState {
  /** How much of the matching rows the selection holds. */
  state: "none" | "some" | "all";
  /** Why the box is disabled (the tooltip), or null when it can be used. */
  disabled: string | null;
  /** Select every matching row, or clear the selection when all are selected. */
  onToggle(): void;
}

export function SelectAllHeader({ p }: { p: SelectAllState }): ReactNode {
  const box = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (box.current) box.current.indeterminate = p.state === "some";
  }, [p.state]);
  const title = p.disabled ?? undefined;
  return (
    <div role="columnheader" aria-colindex={1} aria-label="Select" data-fixed="true" className="hcell hcell-check" style={{ width: CHECK_WIDTH }} title={title}>
      <input
        ref={box}
        type="checkbox"
        aria-label="Select all"
        title={title}
        checked={p.state === "all"}
        disabled={p.disabled !== null}
        onMouseDown={(e) => e.preventDefault()}
        onChange={p.onToggle}
      />
    </div>
  );
}

export function RowCheck(p: { checked: boolean; onCheck(e: MouseEvent): void }): ReactNode {
  return (
    // eslint-disable-next-line jsx-a11y/click-events-have-key-events, jsx-a11y/interactive-supports-focus -- the grid (Grid.tsx) holds focus and is the keyboard path to the selection; a row's box is a pointer shortcut for Ctrl+click and not a tab stop
    <div role="gridcell" aria-colindex={1} className="cell cell-check" style={{ width: CHECK_WIDTH }} onClick={p.onCheck}>
      <span role="checkbox" aria-checked={p.checked} aria-label="Select row" className="row-check" />
    </div>
  );
}
