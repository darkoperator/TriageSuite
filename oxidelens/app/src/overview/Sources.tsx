// The sources the case holds (screen 03, below dataset coverage): one row per run, file or trace loaded and not
// removed, with its hosts and who loaded it when, and *Remove* (the analyst's alone: the app's bridge refuses `source
// remove` to an agent). Coverage is per dataset; this is per load, the answer to "what did I load".
//
// Removing asks first. The engine is read for what the removal touches (`source_removal_preview`): the dialog names the
// source's path and its datasets and, when annotations sit on its rows, how many will be orphaned (kept, shown as
// "source removed"); confirming then passes `confirmOrphans`. A refusal for annotations that appeared after the preview
// reads it again and asks again. Nothing here is offered while a job holds the case's writer, and the file on disk is
// never touched. The tabs of a dataset that leaves the case are closed by the shell when the summary after it arrives.
import { useState, type ReactNode } from "react";
import { isCmdError, sourceRemovalPreview, sourceRemove } from "../api";
import type { RemovalPreview } from "../contract/generated/RemovalPreview";
import type { RemoveReport } from "../contract/generated/RemoveReport";
import type { SourceInfo } from "../contract/generated/SourceInfo";
import ConfirmDialog from "../processing/ConfirmDialog";
import { displaySafe } from "../text";

const fmt = (n: number) => n.toLocaleString("en-US");
const counted = (n: number, one: string, many: string) => `${fmt(n)} ${n === 1 ? one : many}`;

/** Every annotation counted, of all four kinds. */
export const orphanTotal = (r: RemoveReport): number => r.orphaned_marks + r.orphaned_tags + r.orphaned_notes + r.orphaned_evidence;

/** The kinds of annotation counted, in words: "2 marks, 1 note". */
function orphanParts(r: RemoveReport): string {
  return [
    r.orphaned_marks > 0 ? counted(r.orphaned_marks, "mark", "marks") : null,
    r.orphaned_tags > 0 ? counted(r.orphaned_tags, "tag", "tags") : null,
    r.orphaned_notes > 0 ? counted(r.orphaned_notes, "note", "notes") : null,
    r.orphaned_evidence > 0 ? counted(r.orphaned_evidence, "Timeline evidence row", "Timeline evidence rows") : null,
  ].filter(Boolean).join(", ");
}

/** What a source of each kind is called, and what of it is on disk. */
const kindWords = (kind: string): { what: string; onDisk: string } =>
  kind === "run" ? { what: "run", onDisk: "run folder" }
  : kind === "trace" ? { what: "trace", onDisk: "trace folder" }
  : { what: "file", onDisk: "file" };

/** The kind of a source and, for a run or a trace, its name. */
const kindCell = (s: SourceInfo): string => `${kindWords(s.kind).what}${s.run_id === null ? "" : ` ${displaySafe(s.run_id)}`}`;

/** What the confirmation says about removing the source `p` describes. */
export function removalText(p: RemovalPreview): string {
  const { what, onDisk } = kindWords(p.kind);
  const datasets = p.datasets.length === 0
    ? "It feeds no dataset."
    : `Its rows leave the case from ${counted(p.datasets.length, "dataset", "datasets")} (${p.datasets.join(", ")}); a dataset no other source feeds leaves every view.`;
  // A run that fed no dataset is in no view, but nothing superseded it.
  const superseded = p.in_view || p.datasets.length === 0 ? "" : " A later run superseded it: none of its rows is in a view now, so what the datasets show does not change.";
  const total = orphanTotal(p.annotations);
  const orphans = total === 0
    ? ""
    : ` ${counted(total, "annotation sits", "annotations sit")} on its rows (${orphanParts(p.annotations)}): ${total === 1 ? "it is" : "they are"} kept, and will show as "source removed".`;
  return `Remove the ${what} ${p.path} from the case? ${datasets}${superseded}${orphans} The ${onDisk} on disk is not changed.`;
}

/** The note after a removal: what it orphaned, and how many of those came after the analyst confirmed. */
export function removedNote(path: string, shown: RemoveReport, report: RemoveReport): string {
  const total = orphanTotal(report);
  if (total === 0) return `Removed ${path}.`;
  const after = total - orphanTotal(shown);
  const more = after > 0 ? ` (${fmt(after)} added after you confirmed)` : "";
  return `Removed ${path}; ${counted(total, "annotation", "annotations")}${more} now show as "source removed".`;
}

type Asking = { preview: RemovalPreview; pending: string | null };

export default function Sources({
  sources, busy, onError, onNote,
}: {
  sources: readonly SourceInfo[];
  /** A job holds the writer (a load, an import, an export or a removal): *Remove*, and the dialog's confirm, are off
   *  until it ends. */
  busy: boolean;
  onError(e: unknown): void;
  /** What a removal did, for the status bar. */
  onNote(text: string): void;
}): ReactNode {
  // Sources this window removed whose row the summary still lists: the summary after the removal drops them, and until
  // it arrives their *Remove* must not be offered again.
  const [gone, setGone] = useState<ReadonlySet<number>>(new Set());
  const live = sources.filter((s) => !s.removed && !gone.has(s.id));
  // The source whose preview is being read, and the dialog once it is.
  const [reading, setReading] = useState<number | null>(null);
  const [asking, setAsking] = useState<Asking | null>(null);

  const ask = async (id: number) => {
    setReading(id);
    try {
      setAsking({ preview: await sourceRemovalPreview(id, "overview:remove-preview"), pending: null });
    } catch (e) {
      onError(e);
    } finally {
      setReading(null);
    }
  };

  const confirm = async (a: Asking) => {
    const orphans = orphanTotal(a.preview.annotations) > 0;
    setAsking({ ...a, pending: "Removing the source…" });
    try {
      const report = await sourceRemove(a.preview.source_id, orphans);
      setGone((g) => new Set(g).add(a.preview.source_id));
      setAsking(null);
      onNote(removedNote(a.preview.path, a.preview.annotations, report));
    } catch (e) {
      // Annotations were added since the preview: read it again and ask again, with their count.
      if (!orphans && isCmdError(e) && e.code === "refused") {
        try {
          const preview = await sourceRemovalPreview(a.preview.source_id, "overview:remove-preview");
          if (orphanTotal(preview.annotations) > 0) {
            setAsking({ preview, pending: null });
            return;
          }
        } catch {
          // Reported below as the removal's own failure.
        }
      }
      setAsking(null);
      onError(e);
    }
  };

  if (live.length === 0) return <p className="overview-note">No source is loaded: load a run or a trace, or open a file, from the top bar.</p>;
  return (
    <>
      <div className="cov-scroll">
        <table className="cov-table sources-table" aria-label="Loaded sources">
          <thead>
            <tr>
              <th scope="col">Source</th>
              <th scope="col">Kind</th>
              <th scope="col">Hosts</th>
              <th scope="col">Loaded</th>
              <th scope="col" aria-label="Actions" />
            </tr>
          </thead>
          <tbody>
            {live.map((s) => {
              const path = displaySafe(s.path);
              return (
                <tr key={s.id}>
                  <th scope="row" className="source-path" title={path}>{path}</th>
                  <td>{kindCell(s)}</td>
                  <td>{s.hosts.length === 0 ? "no host" : s.hosts.map(displaySafe).join(", ")}</td>
                  <td className="cov-dim">{`${displaySafe(s.loaded_at)} by ${displaySafe(s.loaded_by)}`}</td>
                  <td>
                    <button
                      type="button" className="link-button" aria-label={`Remove ${path}`} disabled={busy || reading !== null || asking !== null}
                      title={busy ? "a change to the case is running" : undefined} onClick={() => void ask(s.id)}
                    >
                      Remove…
                    </button>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <p className="overview-note cov-footer">
        removing a source takes its rows out of the case; the file on disk is never changed, and it can be loaded again
      </p>
      {asking !== null && (
        <ConfirmDialog
          title="Remove source?"
          body={displaySafe(removalText(asking.preview))}
          confirm={orphanTotal(asking.preview.annotations) > 0 ? "Remove and orphan them" : "Remove"}
          keep="Keep it"
          pending={asking.pending}
          blocked={busy ? "Another change to the case is running; remove the source once it ends." : null}
          onConfirm={() => void confirm(asking)}
          onKeep={() => setAsking(null)}
        />
      )}
    </>
  );
}
