// Keyboard handling of the shell. Keys do nothing while the analyst is typing: a text input, a text area, a select or
// an editable element has the focus.
import { useEffect, useRef } from "react";

export function isTypingTarget(t: EventTarget | null): boolean {
  if (!(t instanceof HTMLElement)) return false;
  if (t.isContentEditable || t.tagName === "TEXTAREA" || t.tagName === "SELECT") return true;
  if (t.tagName !== "INPUT") return false;
  const type = (t as HTMLInputElement).type;
  return !["button", "checkbox", "radio", "submit", "reset", "range", "color", "file", "image"].includes(type);
}

type KeyLine = ReadonlyArray<readonly [string, string]>;

/** The row keys of a grid; a merged tab has no cell to take I, F or K from. */
const ROW_KEYS: KeyLine = [
  ["X", "malicious"],
  ["S", "suspicious"],
  ["U", "clear mark"],
  ["M", "malicious → timeline"],
  ["T", "tag"],
  ["N", "note"],
  ["A", "attach"],
];
const CELL_KEYS: KeyLine = [
  ["I", "add as IOC"],
  ["F", "find everywhere"],
  ["K", "stack column"],
  ["Space", "full value"],
  ["Enter", "row detail"],
  ["Ctrl+C", "copy"],
  ["Ctrl+Shift+C", "copy rows"],
];
const PANE_KEYS: KeyLine = [["Ctrl+[ Ctrl+]", "panes"]];
/** A SQL tab's keys (`sql/SqlTab.tsx`): run in the editor, and the marking keys on a result that keeps `_ox_row`. */
const SQL_KEYS: KeyLine = [
  ["Ctrl+Enter", "run"],
  ["X", "malicious"],
  ["S", "suspicious"],
  ["U", "clear mark"],
  ["M", "malicious → timeline"],
];
/** The Timeline sheet's keys (`records/TimelineSheet.tsx`). */
const TIMELINE_KEYS: KeyLine = [
  ["N", "new entry"],
  ["Enter", "edit"],
  ["R", "mark reviewed"],
  ["Del", "remove (keeps evidence rows)"],
];

/** The Review tab's keys (`review/ReviewTab.tsx`). */
const REVIEW_KEYS: KeyLine = [
  ["↑ ↓", "select"],
  ["A", "accept"],
  ["E", "accept and edit"],
  ["R", "reject"],
];

/** The Hosts, Accounts and IOCs sheets' keys (`records/RecordSheet.tsx`). */
const RECORD_KEYS: KeyLine = [
  ["↑ ↓", "select"],
  ["Enter", "edit"],
];

/** The keys live on a tab of `kind`, in the order the key strip shows them: only what works there. A grouped grid
 *  (`grouped`) takes the row keys, I, F and K on its focused data row, and none of the flat grid's other cell keys; the Timeline
 *  sheet (`timeline`) has its own, the record sheets (`sheet`) theirs, and the Review tab (`review`) its own. */
export function keyStrip(kind: "overview" | "sheet" | "timeline" | "review" | "processing" | "dataset" | "merged" | "find" | "sql" | "stack" | "grouped" | null): KeyLine {
  if (kind === "sql") return [...SQL_KEYS, ...PANE_KEYS];
  if (kind === "timeline") return [...TIMELINE_KEYS, ...PANE_KEYS];
  if (kind === "dataset") return [...ROW_KEYS, ...CELL_KEYS, ...PANE_KEYS];
  if (kind === "grouped") return [...ROW_KEYS, ...CELL_KEYS.slice(0, 3), ...PANE_KEYS];
  if (kind === "merged") return [...ROW_KEYS, ...PANE_KEYS];
  if (kind === "sheet") return [...RECORD_KEYS, ...PANE_KEYS];
  if (kind === "review") return [...REVIEW_KEYS, ...PANE_KEYS];
  return PANE_KEYS;
}

export interface ShellKeys {
  toggleLeft(): void;
  toggleRight(): void;
}

/** Ctrl+[ folds or unfolds the left pane, Ctrl+] the right one. */
export function useShellKeys(keys: ShellKeys, enabled: boolean): void {
  const ref = useRef(keys);
  useEffect(() => {
    ref.current = keys;
  });
  useEffect(() => {
    if (!enabled) return;
    const onKey = (e: KeyboardEvent) => {
      if (!e.ctrlKey || e.altKey || e.metaKey || e.shiftKey || isTypingTarget(e.target)) return;
      if (e.key === "[") ref.current.toggleLeft();
      else if (e.key === "]") ref.current.toggleRight();
      else return;
      e.preventDefault();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [enabled]);
}
