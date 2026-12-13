// The selection bar: while more than one row is selected, the count and the row actions as buttons, each running the
// same action as its key (`useRowActions.run`), so a button acts on exactly the rows its key would. One row (a plain
// click) or none draws nothing, so ordinary browsing keeps the chip bar.
//
// It knows nothing of the grid it sits on: a count in, a key out, and a way to empty the selection. `SelectionRow` lays
// it over the row it is given (the chip bar's, `.chip-row` in grid.css, absolutely positioned), so the rows below never
// move when it comes or goes, and makes the covered controls inert so Tab never lands on what cannot be seen. It never
// wraps: on a narrow window it scrolls sideways, the count and Clear selection held at its two ends.
//
// Esc on any of its buttons empties the selection, as Esc in the grid does. After a mark button, Esc or Clear selection,
// focus goes back to the grid it sits over (`returnFocus`), so the next key works there; Tag… and Attach… open dialogs,
// which hand focus back themselves.
import { useLayoutEffect, useRef, type KeyboardEvent, type ReactNode } from "react";

/** The row keys the bar offers: X, S and U mark; T and A open their dialogs. */
export type SelectionKey = "x" | "s" | "u" | "t" | "a";

export interface SelectionBarProps {
  /** How many rows are selected; fewer than `MIN_ROWS` draws nothing. */
  count: number;
  onRun(key: SelectionKey): void;
  onClearSelection(): void;
  /** Focus the grid the bar sits over: after a mark button, Esc or Clear selection. */
  returnFocus?(): void;
}

/** The mark buttons, in the spec's order: name, the glyph beside it (its reserved colour class), and the key. */
const MARKS: ReadonlyArray<{ key: SelectionKey; name: string; text: string; glyph: string | null; glyphClass: string }> = [
  { key: "x", name: "Mark Malicious (X)", text: "Malicious", glyph: "■", glyphClass: "mark-malicious" },
  { key: "s", name: "Mark Suspicious (S)", text: "Suspicious", glyph: "●", glyphClass: "mark-suspicious" },
  { key: "u", name: "Clear mark (U)", text: "Clear", glyph: null, glyphClass: "" },
];

/** The fewest selected rows the bar shows for: a single row is a plain click, not a batch. */
export const MIN_ROWS = 2;

/** The bar laid over `children` (the chip bar), which are inert while it covers them. */
export function SelectionRow({ children, ...bar }: SelectionBarProps & { children: ReactNode }): ReactNode {
  const under = useRef<HTMLDivElement>(null);
  const covered = bar.count >= MIN_ROWS;
  // React 18 has no `inert` prop: the attribute is set by hand.
  useLayoutEffect(() => {
    const el = under.current;
    if (!el) return;
    if (covered) el.setAttribute("inert", "");
    else el.removeAttribute("inert");
  }, [covered]);
  return (
    <div className="chip-row">
      <div ref={under}>{children}</div>
      <SelectionBar {...bar} />
    </div>
  );
}

export default function SelectionBar({ count, onRun, onClearSelection, returnFocus }: SelectionBarProps): ReactNode {
  if (count < MIN_ROWS) return null;
  const clear = () => {
    onClearSelection();
    returnFocus?.();
  };
  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key !== "Escape") return;
    e.preventDefault();
    e.stopPropagation();
    clear();
  };
  return (
    <div className="selection-bar" role="toolbar" aria-label="Selection" onKeyDown={onKeyDown}>
      <span className="selection-count">
        <span aria-hidden="true">☑ </span>
        {`${count.toLocaleString("en-US")} selected`}
      </span>
      {MARKS.map((m) => (
        <button
          key={m.key}
          type="button"
          className="selection-mark"
          aria-label={m.name}
          aria-keyshortcuts={m.key.toUpperCase()}
          onClick={() => {
            onRun(m.key);
            returnFocus?.();
          }}
        >
          {m.glyph !== null && <span className={m.glyphClass} aria-hidden="true">{m.glyph}</span>}
          <span>{m.text}</span>
          <kbd>{m.key.toUpperCase()}</kbd>
        </button>
      ))}
      <button type="button" aria-keyshortcuts="T" onClick={() => onRun("t")}>Tag…</button>
      <button type="button" aria-keyshortcuts="A" onClick={() => onRun("a")}>Attach…</button>
      <button type="button" className="selection-clear" onClick={clear}>
        <span aria-hidden="true">✕ </span>
        Clear selection
      </button>
    </div>
  );
}
