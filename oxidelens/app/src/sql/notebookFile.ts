// The notebook pane's file paths: *Export…* writes the case's queries to a notebook file picked in a save dialog, and
// *Import…* adds a picked file's queries after the case's own. Both belong to the case they were asked in: `holds` says
// whether it is still the one shown (the case epoch taken before the dialog, and the pane still mounted), and once it
// is not, nothing more is asked of the engine and the outcome is dropped (null).
//
// Every rule is the engine's: an import is refused whole past 1 MiB, for an unknown `format` or `version`, or past 500
// queries, before it is parsed, and otherwise skips what an add would refuse, each with its reason. It stores the text
// and never runs it. The front end shows the report or the refusal as the engine words it.
import { newQueryId, notebookExport, notebookImport } from "../api";
import type { ImportReport } from "../contract/generated/ImportReport";
import { pickNotebookFile, pickNotebookSavePath } from "../dialogs";
import { isStale, messageOf } from "../records/outcomes";

/** What a file path ends in: a neutral line, the engine's refusal, or an import's report. */
export type FileOutcome =
  | { kind: "note"; text: string }
  | { kind: "refused"; text: string }
  | { kind: "imported"; report: ImportReport };

const plural = (n: number, one: string, many: string) => `${n.toLocaleString("en-US")} ${n === 1 ? one : many}`;

/**
 * Runs `work` on the path the dialog `pick` gave, while `holds`; its outcome, or null when the analyst cancelled, the
 * case moved on, or the answer is stale. A failure of the dialog itself goes to `report`.
 */
async function viaDialog(
  pick: () => Promise<string | null>,
  holds: () => boolean,
  report: (e: unknown) => void,
  work: (path: string) => Promise<FileOutcome>,
): Promise<FileOutcome | null> {
  let path: string | null;
  try {
    path = await pick();
  } catch (e) {
    if (holds()) report(e);
    return null;
  }
  if (path === null || !holds()) return null;
  try {
    const outcome = await work(path);
    return holds() ? outcome : null;
  } catch (e) {
    if (!holds() || isStale(e)) return null;
    return { kind: "refused", text: messageOf(e) };
  }
}

/** *Export…*: the case's queries to the file the save dialog names (a read on `slot`, no `case-changed`). */
export function exportNotebook(slot: string, holds: () => boolean, report: (e: unknown) => void): Promise<FileOutcome | null> {
  return viaDialog(pickNotebookSavePath, holds, report, async (path) => {
    const n = await notebookExport(path, slot, newQueryId());
    return { kind: "note", text: `Exported ${plural(n, "query", "queries")} to ${path}.` };
  });
}

/** *Import…*: the picked file's queries after the case's own (a write: `case-changed` with `notebook`). */
export function importNotebook(holds: () => boolean, report: (e: unknown) => void): Promise<FileOutcome | null> {
  return viaDialog(pickNotebookFile, holds, report, async (path) => ({ kind: "imported", report: await notebookImport(path) }));
}

/** The import report's first line: how many were added, and how many skipped. */
export const importSummary = (r: ImportReport): string =>
  `Imported ${plural(r.added, "query", "queries")} · ${r.skipped.length === 0 ? "none" : r.skipped.length.toLocaleString("en-US")} skipped`;
