// Needs attention (screen 03): every finding of the engine's checks, its severity glyph (■ red in the danger colour,
// ▲ amber, ● info), its text and a link to what it names. A check that could not run is one line of the collapsed
// "n checks not run", with its reason; what a check that ran could not cover is listed under it. The list is never
// silently empty: with no finding it says how many checks ran. The engine decides every finding; this draws them.
import { useRef, useState, type ReactNode } from "react";
import type { CheckRun } from "../contract/generated/CheckRun";
import type { Finding } from "../contract/generated/Finding";
import type { FindingOpen } from "../contract/generated/FindingOpen";
import type { Severity } from "../contract/generated/Severity";
import RecordDialog from "../records/RecordDialog";
import { DeclareZoneDialog } from "./CatalogDialogs";
import { displaySafe, displaySafeMultiline } from "../text";

const fmt = (n: number) => n.toLocaleString("en-US");

const SEVERITY: Record<Severity, { glyph: string; cls: string; label: string }> = {
  red: { glyph: "■", cls: "sev-red", label: "red" },
  amber: { glyph: "▲", cls: "sev-amber", label: "amber" },
  info: { glyph: "●", cls: "sev-info", label: "info" },
};

/** The link's words for what a finding opens. */
function action(open: FindingOpen): string {
  switch (open.kind) {
    case "dataset":
      return open.date_range !== null ? "show gap →" : open.group_by.length > 0 ? "grouped rows →" : "open rows →";
    case "tool_log":
      return "tool log →";
    case "inventory":
      return "note →";
    case "declare_zone":
      return "declare zone →";
    case "conversion_failures":
      return "show rows →";
  }
}

/** A dialog the Overview opens over a finding (the tool log, an inventory note). */
type Shown =
  | { kind: "tool_log"; finding: Finding; open: Extract<FindingOpen, { kind: "tool_log" }> }
  | { kind: "inventory"; finding: Finding; open: Extract<FindingOpen, { kind: "inventory" }> }
  | { kind: "declare_zone"; open: Extract<FindingOpen, { kind: "declare_zone" }> };

export interface AttentionActions {
  /** Opens a dataset tab (a finding's rows, or a column's conversion failures). */
  openFinding(open: Extract<FindingOpen, { kind: "dataset" | "conversion_failures" }>): void;
}

export default function Attention({
  checks, error, actions,
}: {
  /** The engine's checks; null while the first read runs ("checking…"). */
  checks: CheckRun[] | null;
  error: string | null;
  actions: AttentionActions;
}): ReactNode {
  const [notRunOpen, setNotRunOpen] = useState(false);
  const [shown, setShown] = useState<Shown | null>(null);
  // Where focus goes after a declaration: the finding that opened it is gone once the checks are read again.
  const head = useRef<HTMLHeadingElement>(null);

  const findings = checks?.flatMap((c) => c.findings) ?? [];
  const ranChecks = checks?.filter((c) => c.state.kind === "ran") ?? [];
  const notRun = checks?.filter((c) => c.state.kind === "not_run") ?? [];
  const heading = checks === null ? "Needs attention · checking…" : `Needs attention · ${fmt(findings.length)}`;

  const open = (f: Finding) => {
    const o = f.open;
    switch (o.kind) {
      case "dataset":
      case "conversion_failures":
        return actions.openFinding(o);
      case "tool_log":
        return setShown({ kind: "tool_log", finding: f, open: o });
      case "inventory":
        return setShown({ kind: "inventory", finding: f, open: o });
      case "declare_zone":
        return setShown({ kind: "declare_zone", open: o });
    }
  };

  const findingRow = (f: Finding, i: number) => {
    const s = SEVERITY[f.severity];
    const text = displaySafe(f.text);
    return (
      <li key={`${f.check}:${i}`} className="finding">
        <span className={`finding-glyph ${s.cls}`} role="img" aria-label={s.label}>{s.glyph}</span>
        <span className="finding-text">{text}</span>
        <button
          type="button"
          className="link-button finding-action"
          aria-label={`${action(f.open)} ${text}`}
          onClick={() => open(f)}
        >
          {action(f.open)}
        </button>
      </li>
    );
  };

  let body: ReactNode;
  if (error !== null) {
    body = <p className="overview-note overview-error" role="alert">{`The checks could not be read: ${displaySafe(error)}`}</p>;
  } else if (checks === null) {
    body = <p className="overview-note">checking…</p>;
  } else {
    body = (
      <>
        {findings.length === 0 && (
          <p className="overview-note">
            {`Nothing found by the ${fmt(ranChecks.length)} ${ranChecks.length === 1 ? "check" : "checks"} that ran.`}
          </p>
        )}
        <ul className="findings">
          {checks.map((c) => (
            <CheckBlock key={c.check} check={c} row={findingRow} />
          ))}
        </ul>
        {notRun.length > 0 && (
          <div className="not-run">
            <button type="button" className="link-button not-run-toggle" aria-expanded={notRunOpen} onClick={() => setNotRunOpen((o) => !o)}>
              {`${fmt(notRun.length)} ${notRun.length === 1 ? "check" : "checks"} not run`}
            </button>
            {notRunOpen && (
              <ul className="not-run-list">
                {notRun.map((c) => (
                  <li key={c.check}>{displaySafe(`${c.title}: not run: ${c.state.kind === "not_run" ? c.state.reason : ""}`)}</li>
                ))}
              </ul>
            )}
          </div>
        )}
      </>
    );
  }

  return (
    <section className="overview-panel attention" aria-label={heading}>
      <h3 className="overview-panel-head" ref={head} tabIndex={-1}>
        <span>{heading}</span>
        <span className="overview-panel-sub"> · computed from the data, each opens the rows behind it</span>
      </h3>
      {body}
      {shown?.kind === "tool_log" && <ToolLogDialog finding={shown.finding} open={shown.open} onClose={() => setShown(null)} />}
      {shown?.kind === "inventory" && <InventoryDialog finding={shown.finding} open={shown.open} onClose={() => setShown(null)} />}
      {shown?.kind === "declare_zone" && <DeclareZoneDialog relation={shown.open.relation} column={shown.open.column} onClose={() => setShown(null)} afterSave={() => head.current} />}
    </section>
  );
}

/** One check's findings, then (for a check that ran but could not cover everything) the lines it could not cover. */
function CheckBlock({ check, row }: { check: CheckRun; row(f: Finding, i: number): ReactNode }): ReactNode {
  return (
    <>
      {check.findings.map(row)}
      {check.truncated && (
        <li className="finding finding-more">
          {displaySafe(`${check.title}: more than these; the check's starter query in the notebook lists them all.`)}
        </li>
      )}
      {check.unchecked.length > 0 && (
        <li className="finding finding-unchecked">
          <span>{displaySafe(`${check.title} could not cover:`)}</span>
          <ul>
            {check.unchecked.map((u, i) => (
              <li key={i}>{displaySafe(u)}</li>
            ))}
          </ul>
        </li>
      )}
    </>
  );
}

/** The tool log of a manifest finding: the manifest's error, its counts and its reason samples, as the engine read them. */
function ToolLogDialog({ finding, open, onClose }: { finding: Finding; open: Extract<FindingOpen, { kind: "tool_log" }>; onClose(): void }): ReactNode {
  return (
    <RecordDialog label={displaySafe(`Tool log: ${open.tool} on ${open.host}`)} onClose={onClose}>
      <p className="tool-log-line">{displaySafe(finding.text)}</p>
      <dl className="tool-log">
        <dt>Error</dt>
        <dd>{open.error === null ? "none given" : displaySafe(open.error)}</dd>
        <dt>Records</dt>
        <dd>{fmt(open.records)}</dd>
        <dt>Failed</dt>
        <dd>{fmt(open.failed)}</dd>
        <dt>Reason samples</dt>
        <dd>
          {open.reason_samples.length === 0 ? (
            "none given"
          ) : (
            <ul className="tool-log-samples">
              {open.reason_samples.map((s, i) => (
                <li key={i}>{displaySafe(s)}</li>
              ))}
            </ul>
          )}
        </dd>
      </dl>
      <p className="form-hint">{displaySafe(`From the run_manifest.json of source ${open.source_id}.`)}</p>
      <div className="form-buttons">
        <button type="button" onClick={onClose}>Close</button>
      </div>
    </RecordDialog>
  );
}

/** An inventory note: its `detail_json` as text, line breaks kept. */
function InventoryDialog({ finding, open, onClose }: { finding: Finding; open: Extract<FindingOpen, { kind: "inventory" }>; onClose(): void }): ReactNode {
  return (
    <RecordDialog label="Inventory note" onClose={onClose}>
      <p className="tool-log-line">{displaySafe(finding.text)}</p>
      <pre className="inventory-detail">{displaySafeMultiline(open.detail_json)}</pre>
      <div className="form-buttons">
        <button type="button" onClick={onClose}>Close</button>
      </div>
    </RecordDialog>
  );
}
