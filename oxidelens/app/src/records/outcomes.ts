// What the screens say about a row write: the engine's own reasons, shown in the status bar without the error code (a
// refusal is the analyst's answer, not a fault), and the 10,000-row cap checked before any round trip (ruling S10).
import { isCmdError } from "../api";
import type { PromoteOutcome } from "../contract/generated/PromoteOutcome";
import type { RowOutcome } from "../contract/generated/RowOutcome";
import { MAX_ACTION_ROWS } from "../grid/selection";

const fmt = (n: number) => n.toLocaleString("en-US");

/** The refusal of a selection past the cap, worded as the engine words it. */
export const tooManyRows = (n: number): string => `select at most ${fmt(MAX_ACTION_ROWS)} rows (you have ${fmt(n)})`;

/** An answer that lost to a newer query, or to the case closing: not drawn, never an error. */
export const isStale = (e: unknown): boolean =>
  isCmdError(e) && (e.code === "superseded" || e.code === "interrupted" || e.code === "no_case");

/**
 * Hands `report` what to show for a failed write or read: the engine's message alone for a refusal of what was asked
 * (`invalid`, `refused`, `not_found`), the code and message for anything else, nothing for a stale answer.
 */
export function reportFailure(e: unknown, report: (e: unknown) => void): void {
  if (isStale(e)) return;
  if (isCmdError(e) && (e.code === "invalid" || e.code === "refused" || e.code === "not_found")) report(new Error(e.message));
  else report(e);
}

/** A failure as a dialog shows it: the engine's message for a refusal of what was asked, else the code with it. */
export function messageOf(e: unknown): string {
  if (isCmdError(e)) return e.code === "invalid" || e.code === "refused" || e.code === "not_found" ? e.message : `${e.code}: ${e.message}`;
  return e instanceof Error ? e.message : String(e);
}

/** The engine's text for the rows: the first reason, and how many more there were (`what` says of them). Null for none. */
function describe(reasons: string[], what = "not changed"): string | null {
  if (reasons.length === 0) return null;
  const more = reasons.length - 1;
  return more === 0 ? reasons[0] : `${reasons[0]} (and ${fmt(more)} more ${more === 1 ? "row" : "rows"} ${what})`;
}

/** The rows a batch write (T, attach, Find's S) did not take. A row already as asked is done and says nothing. */
export const rowRefusals = (outcomes: readonly RowOutcome[]): string | null =>
  describe(outcomes.filter((o) => !o.done).map((o) => o.reason ?? `row ${o.row_id} was not changed`));

/**
 * What a mark write (X, S, U) has to say: `refused`, the rows it did not take (an error); `note`, the rows it took or
 * left as they were with a reason (another analyst's mark, a mark cleared from under evidence by U), for the status
 * bar's note. The caller's own mark asked again is done with no reason (the engine's quiet no-op) and says nothing.
 */
export const markReport = (outcomes: readonly RowOutcome[]): { refused: string | null; note: string | null } => ({
  refused: rowRefusals(outcomes),
  note: describe(outcomes.flatMap((o) => (o.done && o.reason !== null ? [o.reason] : [])), "with a note"),
});

/** Shows a mark write's report: refusals as an error, notes through `note` (as an error where there is none). */
export function showMarkReport(
  outcomes: readonly RowOutcome[], report: (e: unknown) => void, note: ((text: string | null) => void) | undefined,
): void {
  const { refused, note: text } = markReport(outcomes);
  if (refused !== null) report(new Error(refused));
  if (note) note(text);
  else if (text !== null) report(new Error(text));
}

/** The rows M made no entry for and found none on. */
export const promoteRefusals = (outcomes: readonly PromoteOutcome[]): string | null =>
  describe(outcomes.filter((o) => o.entry_id === null).map((o) => o.reason ?? `row ${o.row_id} was not promoted`));

/** The entry M answers with for the first row that has one: the new entry, or the one the row is already evidence on. */
export const promotedEntry = (outcomes: readonly PromoteOutcome[]): number | null =>
  outcomes.find((o) => o.entry_id !== null)?.entry_id ?? null;
