import type { ConfigFinding } from "../contract/generated/ConfigFinding";
import { displaySafe } from "../text";

const SEVERITY_LABEL: Record<ConfigFinding["severity"], string> = {
  error: "Error",
  warning: "Warning",
  info: "Info",
  unknown: "Finding",
};

/** What a `config check` found, a line for each; nothing when it found nothing. */
export default function Findings({ label, findings }: { label: string; findings: readonly ConfigFinding[] }) {
  if (findings.length === 0) return null;
  return (
    <ul role="list" aria-label={label} className="settings-findings">
      {findings.map((f, i) => {
        const where = [f.tool, f.key].filter((x): x is string => x !== null && x !== "").join(".");
        return (
          <li key={i} className={`settings-finding is-${f.severity}`}>
            <span className="settings-finding-severity">{SEVERITY_LABEL[f.severity]}</span>
            {where !== "" && <code>{displaySafe(where)}</code>}
            <span>{displaySafe(f.message)}</span>
          </li>
        );
      })}
    </ul>
  );
}
