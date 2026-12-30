// The bar below the top bar that tells what a load did and the analyst should know: the traces that were not loaded and
// why, those that were in the case already, and each warning of what did load. It stays until dismissed or until the
// next load. Every string goes through `displaySafe`: names, reasons and warnings hold text of the evidence.
import type { ReactNode } from "react";
import type { LoadReport } from "../contract/generated/LoadReport";
import type { TraceLoadReport } from "../contract/generated/TraceLoadReport";
import { displaySafe } from "../text";

export interface LoadNotice {
  /** Whether it says that something was not loaded; shown as an alert. */
  failed: boolean;
  text: string;
}

const warningsOf = (name: string, report: LoadReport): LoadNotice[] =>
  report.warnings.map((w) => ({ failed: false, text: `${name}: ${w}` }));

/** What there is to say of the run or the file loaded from `path`. */
export const sourceNotices = (noun: "Run" | "File", path: string, report: LoadReport): LoadNotice[] =>
  warningsOf(`${noun} ${path.split(/[\\/]/).filter(Boolean).pop() ?? path}`, report);

/** What there is to say of the traces: none for one that loaded without a warning. */
export const traceNotices = (report: TraceLoadReport): LoadNotice[] => [
  ...report.failed.map((f) => ({ failed: true, text: `Trace ${f.trace} was not loaded: ${f.reason}` })),
  ...report.already.map((name) => ({ failed: false, text: `Trace ${name} was already in the case.` })),
  ...report.loaded.flatMap((t) => warningsOf(`Trace ${t.trace}`, t.report)),
];

export default function LoadNotices({ notices, onDismiss }: { notices: readonly LoadNotice[]; onDismiss(): void }): ReactNode {
  return (
    <div className="view-notices load-notices" role="region" aria-label="Load notices">
      <div className="view-notices-body">
        {notices.map((n, i) => (
          <p key={i} role={n.failed ? "alert" : "status"} className={n.failed ? "view-error" : "view-note"}>{displaySafe(n.text)}</p>
        ))}
      </div>
      <button type="button" className="icon-button" aria-label="Dismiss load notices" onClick={onDismiss}>×</button>
    </div>
  );
}
