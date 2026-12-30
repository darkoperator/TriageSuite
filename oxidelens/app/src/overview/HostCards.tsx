// The host cards of the Overview (screen 03): one card per host as `host_cards` answers it. Every fact is the
// engine's; a fact the engine has not got is said, never left out. *open datasets →* narrows the left pane's Datasets
// to the host and takes focus there.
import type { ReactNode } from "react";
import type { HostCard } from "../contract/generated/HostCard";
import type { HostCards as Cards } from "../contract/generated/HostCards";
import type { MarkState } from "../contract/generated/MarkState";
import type { RunState } from "../contract/generated/RunState";
import { MARK_GLYPH, MARK_LABEL, markClass } from "../records/MarkGlyph";
import { displaySafe } from "../text";

const fmt = (n: number) => n.toLocaleString("en-US");
/** The card's order of the marks: ● Suspicious, ■ Malicious, □ Malicious not on the Timeline, ◆ Agent: malicious. */
const CARD_MARKS: readonly MarkState[] = ["suspicious", "malicious", "malicious_flagged", "agent_malicious"];

/** The run badge: its text and its token class, picked from the engine's `RunState`. */
function badge(state: RunState): { text: string; cls: string; title?: string } {
  switch (state.kind) {
    case "complete":
      return { text: "run complete", cls: "badge-ok" };
    case "partial": {
      const n = state.failed.length;
      return { text: `partial · ${fmt(n)} ${n === 1 ? "tool" : "tools"} failed`, cls: "badge-suspicious" };
    }
    case "loose":
      return { text: "loose files", cls: "badge-plain", title: "Its rows are loose files loaded for it; no run holds it." };
    case "trace":
      return { text: "trace", cls: "badge-plain", title: "Only a trace names it; no run or loose file of it is in the case." };
    case "unchecked":
      return { text: "run not checked", cls: "badge-plain", title: "Its run has no run_manifest.json, so what ran is not known." };
  }
}

function Card({ card, zone, onOpenDatasets }: { card: HostCard; zone: string; onOpenDatasets(host: string): void }): ReactNode {
  const host = displaySafe(card.host);
  const b = badge(card.run_state);
  const what = [card.os ?? "OS not recorded", ...(card.collection === null ? [] : [card.collection]), card.role === null ? "no role" : `role: ${card.role}`];
  const collected =
    card.run_state.kind === "trace"
      ? "known from a trace, no run of it is loaded"
      : card.collected_at_shown === null
        ? "collected: no run_manifest.json"
        : `collected ${card.collected_at_shown} ${zone}`;
  const hostZone = card.host_zone === null ? "host zone unknown" : `host zone ${card.host_zone}`;
  const run = card.run_id === null ? "no run" : `run ${card.run_id}`;
  return (
    <article className="host-card" aria-label={host}>
      <header className="host-card-head">
        <h3 className="host-card-name">{host}</h3>
        <span className={`badge ${b.cls}`} title={b.title}>{b.text}</span>
      </header>
      {card.run_state.kind === "partial" && (
        <p className="host-card-line host-card-failed">{displaySafe(`failed: ${card.run_state.failed.join(", ")}`)}</p>
      )}
      <p className="host-card-line">{displaySafe(what.join(" · "))}</p>
      <p className="host-card-line">{displaySafe(`${collected} · ${hostZone}`)}</p>
      <p className="host-card-line">{displaySafe(`${fmt(card.datasets)} datasets · ${fmt(card.rows)} rows · ${run}`)}</p>
      <p className="host-card-line host-card-marks">
        {CARD_MARKS.map((m) => (
          <span key={m} className="host-card-mark" role="img" aria-label={`${fmt(card.marks[m])} ${MARK_LABEL[m]}`}>
            <span className={markClass(m)} aria-hidden="true">{MARK_GLYPH[m]}</span>
            <span aria-hidden="true">{` ${fmt(card.marks[m])}`}</span>
          </span>
        ))}
        <button type="button" className="link-button" aria-label={`open datasets of ${host} →`} onClick={() => onOpenDatasets(card.host)}>
          open datasets →
        </button>
      </p>
    </article>
  );
}

export default function HostCards({
  cards, error, zone, onOpenDatasets,
}: {
  /** The engine's cards; null while the first read runs. */
  cards: Cards | null;
  /** The read's failure, as a dialog words it; null when there is none. */
  error: string | null;
  zone: string;
  onOpenDatasets(host: string): void;
}): ReactNode {
  if (error !== null) return <p className="overview-note overview-error" role="alert">{`The host cards could not be read: ${displaySafe(error)}`}</p>;
  if (cards === null) return <p className="overview-note">Reading the hosts…</p>;
  if (cards.cards.length === 0) return <p className="overview-note">No host: the case holds loose files only, or nothing yet.</p>;
  return (
    <>
      <div className="host-cards">
        {cards.cards.map((c) => (
          <Card key={c.host} card={c} zone={zone} onOpenDatasets={onOpenDatasets} />
        ))}
      </div>
      {cards.truncated && <p className="overview-note">{`${fmt(cards.cards.length)} of ${fmt(cards.total)} hosts shown.`}</p>}
    </>
  );
}
