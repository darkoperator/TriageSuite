// The top bar: app name, case name, what the case holds, the agent chip (`AgentChip`), the analyst, *Find…* (an empty
// Find tab), *SQL* (an empty SQL tab) and the three load buttons. It keeps one line: the case's own text (its name, what
// it holds, the analyst) gives way, cut with an ellipsis, and the chip and the buttons keep their size.
import type { CaseSummary } from "../contract/generated/CaseSummary";
import type { RecordExport } from "../dialogs";
import { displaySafe } from "../text";
import { ExportMenu } from "../views/ExportDialog";
import AgentChip from "./AgentChip";

export default function TopBar({
  summary, analyst, busy, exporting, onExport, onLoadRun, onLoadTrace, onOpenCsv, onClose, onFind, onSql, onSettings, onReview, onError,
}: {
  summary: CaseSummary;
  analyst: string | null;
  busy: boolean;
  /** An export is running: the menu is off until it ends (one at a time). */
  exporting: boolean;
  onExport(kind: RecordExport): void;
  onLoadRun(): void;
  onLoadTrace(): void;
  onOpenCsv(): void;
  onClose(): void;
  /** Opens an empty Find tab. */
  onFind(): void;
  /** Opens an empty SQL tab. */
  onSql(): void;
  /** Opens the settings dialog; gets the gear button so focus can return to it. */
  onSettings(gear: HTMLButtonElement): void;
  /** Shows the Review tab (the agent chip). */
  onReview(): void;
  /** A read that failed (the agent chip's). */
  onError(e: unknown): void;
}) {
  const hosts = summary.hosts.length;
  const sources = summary.sources.filter((s) => !s.removed).length;
  const rows = summary.relations.reduce((n, r) => n + r.rows, 0);
  return (
    <header className="top-bar">
      <strong className="app-name">OxideLens</strong>
      <span className="case-name" title={displaySafe(summary.name)}>{displaySafe(summary.name)}</span>
      <span className="case-counts">{`${hosts} hosts · ${sources} sources · ${rows} rows`}</span>
      <span className="top-spacer" />
      <AgentChip caseId={summary.case_id} onOpenReview={onReview} onError={onError} />
      <span className="analyst" title="Analyst">{analyst === null ? "no analyst name" : displaySafe(analyst)}</span>
      <button type="button" onClick={onFind}>Find…</button>
      <button type="button" onClick={onSql}>SQL</button>
      <button type="button" disabled={busy} onClick={onLoadRun}>Load run…</button>
      <button type="button" disabled={busy} onClick={onLoadTrace}>Load trace…</button>
      <button type="button" disabled={busy} onClick={onOpenCsv}>Open CSV…</button>
      <ExportMenu disabled={exporting} onChoose={onExport} />
      <button type="button" onClick={onClose}>Close case</button>
      <button type="button" className="icon-button" aria-label="Settings" title="Settings" onClick={(e) => onSettings(e.currentTarget)}>⚙</button>
    </header>
  );
}
