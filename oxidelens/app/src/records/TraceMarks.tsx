// What the screens say of a trace's rows: a trace is read from event records, so its rows are none themselves, and an
// analyst must not take one for the other. Both marks are words, never a color alone.
import type { ReactNode } from "react";
import { TRACE_RELATIONS } from "../contract/generated/limits";
import type { RelationKind } from "../contract/generated/RelationKind";

/**
 * Whether a relation of the case is one of traces, as the engine's `RelationInfo::is_trace` decides it: a case made
 * before the names were kept can have a loose file under one. A row says it itself (`derived`).
 */
export const isTrace = (relation: string, kind: RelationKind | undefined): boolean => kind === "dataset" && TRACE_RELATIONS.includes(relation);

/** Whether a cell is the `link` of a trace's row (`trace`) that rests on the time alone. `text` is the stored text. */
export const isTimeOnly = (trace: boolean, column: string, text: string | null): boolean =>
  trace && column === "link" && text === "time_only";

/** Whether the summary of a trace's row (`derived`) says at its end, where the engine puts the `link`, that only the time ties it. */
export const summaryIsTimeOnly = (derived: boolean, summary: string): boolean =>
  derived && (summary === "time_only" || summary.endsWith(" · time_only"));

const CLOCK = "◷";
/** The mark's words alone, for a name read aloud. */
export const TIME_ONLY_WORDS = "time only";
/** The mark as text, for measuring a column that shows it. */
export const TIME_ONLY_TEXT = `${CLOCK} ${TIME_ONLY_WORDS}`;

/** Shown in place of the stored `time_only`. */
export function TimeOnly(): ReactNode {
  return (
    <span className="time-only" title="Linked by the time alone. Stored: time_only">
      <span aria-hidden="true">{CLOCK}</span> {TIME_ONLY_WORDS}
    </span>
  );
}

/** Beside the name of a row, or of its dataset in a list where the event it was read from may be listed too. */
export function FromTrace(): ReactNode {
  return <span className="badge" title="Read from event records, and none itself">from a trace</span>;
}
