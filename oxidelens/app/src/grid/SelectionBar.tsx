// The selection bar: while rows are selected, the count and the row actions as buttons, each running the same action as
// its key (`useRowActions.run`), so a button acts on exactly the rows its key would. It draws nothing for no rows.
//
// It knows nothing of the grid it sits on: a count in, a key out, and a way to empty the selection. The grid places it
// over the chip bar's row (`.chip-row` in grid.css, absolutely positioned), so the rows never move when it comes or goes.
import type { ReactNode } from "react";

/** The row keys the bar offers: X, S and U mark; T and A open their dialogs. */
export type SelectionKey = "x" | "s" | "u" | "t" | "a";

export interface SelectionBarProps {
  /** How many rows are selected; 0 draws nothing. */
  count: number;
  onRun(key: SelectionKey): void;
  onClearSelection(): void;
}

/** The mark buttons, in the spec's order: name, the glyph beside it (its reserved colour class), and the key. */
const MARKS: ReadonlyArray<{ key: SelectionKey; name: string; text: string; glyph: string | null; glyphClass: string }> = [
  { key: "x", name: "Mark Malicious (X)", text: "Malicious", glyph: "■", glyphClass: "mark-malicious" },
  { key: "s", name: "Mark Suspicious (S)", text: "Suspicious", glyph: "●", glyphClass: "mark-suspicious" },
  { key: "u", name: "Clear mark (U)", text: "Clear", glyph: null, glyphClass: "" },
];

export default function SelectionBar({ count, onRun, onClearSelection }: SelectionBarProps): ReactNode {
  if (count <= 0) return null;
  return (
    <div className="selection-bar" role="toolbar" aria-label="Selection">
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
          onClick={() => onRun(m.key)}
        >
          {m.glyph !== null && <span className={m.glyphClass} aria-hidden="true">{m.glyph}</span>}
          <span>{m.text}</span>
          <kbd>{m.key.toUpperCase()}</kbd>
        </button>
      ))}
      <button type="button" aria-keyshortcuts="T" onClick={() => onRun("t")}>Tag…</button>
      <button type="button" aria-keyshortcuts="A" onClick={() => onRun("a")}>Attach…</button>
      <button type="button" className="selection-clear" onClick={onClearSelection}>
        <span aria-hidden="true">✕ </span>
        Clear selection
      </button>
    </div>
  );
}
