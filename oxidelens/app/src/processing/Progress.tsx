// A run's progress as its stream said it: one table per collected host, keyed by the host's `output_id` (one machine
// collected twice is two hosts of the same name), each tool on one row with its status, duration, rows and most telling
// message. Hayabusa's invocations arrive already folded into one row. Durations are formatted from `duration_ms` with
// integer arithmetic: no `Date`, no `Intl`.
import type { HostProgress } from "../contract/generated/HostProgress";
import type { RunProgress } from "../contract/generated/RunProgress";
import type { ToolStatus } from "../contract/generated/ToolStatus";
import { displaySafe } from "../text";

/** `ms` as `850 ms`, `1.2 s`, `1 min 5 s` or `1 h 2 min`, rounding down; integer arithmetic only. */
export function formatDuration(ms: number): string {
  const whole = Number.isFinite(ms) && ms > 0 ? Math.floor(ms) : 0;
  if (whole < 1000) return `${whole} ms`;
  const seconds = Math.floor(whole / 1000);
  if (seconds < 60) return `${seconds}.${Math.floor((whole % 1000) / 100)} s`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes} min ${seconds % 60} s`;
  return `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

/** A tool's message on one line: a multi-line message (an external tool's stderr) has its line breaks, and the
 *  space around them, folded to one space, rather than shown as escapes. */
export const oneLine = (text: string): string => text.replace(/\s*[\r\n]+\s*/g, " ").trim();

const HOST_STATUS: Record<HostProgress["status"], string> = {
  running: "running", ok: "ok", partial: "partial", failed: "failed", cancelled: "cancelled", unknown: "unknown",
};
const TOOL_STATUS: Record<ToolStatus, string> = {
  running: "running", ok: "ok", skipped: "skipped", not_found: "not found", cancelled: "cancelled", failed: "failed", unknown: "unknown",
};
/** The colour each status is drawn in: a fixed class per status, never text from the run. */
const TONE: Record<ToolStatus | HostProgress["status"], string> = {
  running: "proc-tone-running", ok: "proc-tone-ok", partial: "proc-tone-warn", failed: "proc-tone-bad", cancelled: "proc-tone-muted",
  skipped: "proc-tone-muted", not_found: "proc-tone-muted", unknown: "proc-tone-muted",
};

function HostTable({ host }: { host: HostProgress }) {
  const name = `Host ${displaySafe(host.host)}`;
  return (
    <table className="proc-host" aria-label={`${name}, ${HOST_STATUS[host.status]}`}>
      <caption>
        <span className="proc-host-name">{name}</span>
        {host.capture_type !== null && <span className="proc-muted">{` · ${displaySafe(host.capture_type)}`}</span>}
        <span className={`proc-status ${TONE[host.status]}`}>{HOST_STATUS[host.status]}</span>
      </caption>
      <thead>
        <tr>
          <th scope="col">Tool</th>
          <th scope="col">Status</th>
          <th scope="col">Duration</th>
          <th scope="col">Rows</th>
          <th scope="col">Message</th>
        </tr>
      </thead>
      <tbody>
        {host.tools.map((t) => (
          <tr key={t.tool}>
            <th scope="row">{displaySafe(t.tool)}</th>
            <td className={TONE[t.status]}>{TOOL_STATUS[t.status]}</td>
            <td>{t.status === "running" ? "" : formatDuration(t.duration_ms)}</td>
            <td>{t.rows === null ? "" : String(t.rows)}</td>
            <td className="proc-message">{t.message === null ? "" : displaySafe(oneLine(t.message))}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export default function Progress({ progress }: { progress: RunProgress }) {
  if (progress.hosts.length === 0) return null;
  return (
    <section className="proc-progress" aria-label="Progress">
      {progress.hosts.map((h) => (
        <HostTable key={h.output_id} host={h} />
      ))}
      {progress.exit_code !== null && <p className="proc-muted">{`TriageSuite exited ${progress.exit_code}.`}</p>}
    </section>
  );
}
