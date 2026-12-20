// What a list of a find's rows left out: the datasets found in too many rows (`left_out` of `find_row_ids` and of a
// find's merged pages), each in the engine's words. The Find tab's Mark all and preview, and the All hits tab, show it.
import type { ReactNode } from "react";
import { leftOutNote } from "./notes";
import "./find.css";

/** The datasets a list of the find's rows left out, found in too many rows, each in the engine's words; none, nothing. */
export default function LeftOut({ label, relations }: { label: string; relations: string[] }): ReactNode {
  if (relations.length === 0) return null;
  return (
    <ul className="find-left-out" aria-label={label}>
      {relations.map((r) => <li key={r}>{leftOutNote(r)}</li>)}
    </ul>
  );
}
