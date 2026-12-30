// The selected review item, as the Review tab shows it: what it is and who made it, the agent's stated reasoning
// labelled as its own words (in the agent colour), what the case says of it now (an entry's evidence rows re-read and
// re-checked by the engine, a proposal's before and after), what accepting it would link, why a stale proposal is stale
// (the engine's reason, which item of its target changed), the engine's refusal of the last decision on it, and Accept
// (A), Accept and edit (E), Reject (R) and Open rows as a tab. A mark batch has no editor, so it offers no Accept and
// edit (`editable`).
//
// Everything an agent wrote (the title, the reason, a proposal's values, its name) is untrusted text: drawn through
// `displaySafe` as text, never as markup, and cut at `SHOWN_CHARS` with an ellipsis and the whole as a tooltip.
import { useEffect, type ReactNode } from "react";
import { evidenceList } from "../api";
import type { Evidence } from "../contract/generated/Evidence";
import type { EvidenceStanding } from "../contract/generated/EvidenceStanding";
import type { Listing } from "../contract/generated/Listing";
import type { ReviewItem as Item } from "../contract/generated/ReviewItem";
import type { ReviewKind } from "../contract/generated/ReviewKind";
import { reportFailure } from "../records/outcomes";
import { FromTrace } from "../records/TraceMarks";
import { useCaseRead } from "../records/useCaseRead";
import { useShell } from "../shell/context";
import { displaySafe } from "../text";
import { Clipped, ProposalDiff } from "./ProposalDiff";

/** How many evidence rows of an entry the item shows; Open rows lists them all. */
const EVIDENCE_SHOWN = 100;

const STANDING: Record<EvidenceStanding, string> = {
  unchanged: "row unchanged ✓",
  changed: "row changed",
  superseded: "from a superseded run",
  source_removed: "source removed",
};

const KIND_NAME: Record<ReviewKind, string> = { entry: "Entry", record: "Record", batch: "Mark batch", proposal: "Proposal" };

/** The agent's name as its label carries it (`agent:claude` is `claude`). */
export const agentName = (label: string): string => (label.startsWith("agent:") ? label.slice("agent:".length) : label);

/** How an item is named in the queue and above its detail: `Entry E-2`, `Mark batch 1`. Its id is the engine's. */
export const itemName = (item: Item): string => `${KIND_NAME[item.item.kind]} ${item.item.id}`;

/** Whether Accept and edit (E) is offered: an entry, a record and a proposal open an editor; a mark batch has none. */
export const editable = (item: Item): boolean => item.item.kind !== "batch";

/** The entry an entry item is (`E-2` is entry 2), or the batch a batch item is; null for a record or a proposal. */
export function rowsSource(item: Item): { entry: { id: number } } | { batch: { id: number } } | null {
  const { kind, id } = item.item;
  if (kind === "entry") return { entry: { id: Number(id.slice(2)) } };
  if (kind === "batch") return { batch: { id: Number(id) } };
  return null;
}

/** An entry's evidence rows, read from the case (each re-checked by the engine on every read). */
function EvidenceRows({ entryId, active, slot }: { entryId: number; active: boolean; slot: string }): ReactNode {
  const { change, reportError } = useShell();
  const read = useCaseRead<Listing<Evidence>>(
    active ? `evidence:${entryId}` : null,
    change.generation,
    (next) => evidenceList(entryId, EVIDENCE_SHOWN, 0, slot, next()),
    reportError,
  );
  useEffect(() => {
    if (read?.error !== undefined) reportFailure(read.error, reportError);
  }, [read, reportError]);
  if (read === null) return <p className="pane-empty">Reading its evidence…</p>;
  const listing = read.value;
  if (listing === undefined) return <p className="pane-empty">Its evidence could not be read.</p>;
  const rows = listing.items;
  if (rows.length === 0) return <p className="pane-empty">No evidence rows.</p>;
  return (
    <>
      <table className="review-evidence" aria-label="Evidence rows">
        <thead>
          <tr>
            <th scope="col">Dataset</th>
            <th scope="col">Host</th>
            <th scope="col">Row</th>
            <th scope="col">Now</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((ev) => (
            <tr key={ev.row_id}>
              <td>
                {displaySafe(ev.relation)}
                {ev.derived && <> <FromTrace /></>}
              </td>
              <td>{ev.host === null ? "—" : displaySafe(ev.host)}</td>
              <td>
                {/* The engine has cut it, and kept what a trace's row ends with. */}
                {displaySafe(ev.summary)}
              </td>
              <td className={ev.standing === "unchanged" ? "standing-ok" : "standing-warn"}>{STANDING[ev.standing]}</td>
            </tr>
          ))}
        </tbody>
      </table>
      {listing.truncated && <p className="review-hint">{`The first ${EVIDENCE_SHOWN} rows; Open rows as a tab lists them all.`}</p>}
    </>
  );
}

export default function ReviewItem({
  item, active, slot, refusal, live, acceptable, onAccept, onEdit, onReject, onOpenRows,
}: {
  item: Item;
  active: boolean;
  /** The slot prefix its reads run on. */
  slot: string;
  /** The engine's refusal of the last decision on this item, in its words. */
  refusal: string | null;
  /** It can be decided now (the lines are current and no decision runs). */
  live: boolean;
  /** It can be accepted now: live, and not a stale proposal. */
  acceptable: boolean;
  onAccept(): void;
  onEdit(): void;
  onReject(): void;
  onOpenRows(): void;
}): ReactNode {
  const agent = agentName(item.agent);
  const { kind, id } = item.item;
  const stale = item.state === "stale";
  const links = item.links_on_accept;
  return (
    <section className="review-item" aria-label="Selected item">
      <h2 className="review-item-title">
        <span className="review-kind">{itemName(item)}</span> <Clipped text={item.title} />
      </h2>
      <p className="review-meta">
        <span className="agent-words">{`added by agent: ${displaySafe(agent)}`}</span>
        {` · ${item.at_shown} · ${displaySafe(item.state)}`}
      </p>

      <section className="review-reason agent-words" aria-label="Agent's reasoning">
        <h3>{`Agent's reasoning (${displaySafe(agent)})`}</h3>
        {item.reason === null ? (
          <p className="review-none">No reason given</p>
        ) : (
          <p className="review-words">
            <Clipped text={item.reason} multiline testId="agent-reason" />
          </p>
        )}
      </section>

      {kind === "entry" && <EvidenceRows entryId={Number(id.slice(2))} active={active} slot={`${slot}:evidence`} />}
      {kind === "proposal" && <ProposalDiff id={Number(id)} active={active} slot={`${slot}:proposal`} />}

      {links.length > 0 && (
        <div className="review-links">
          <h3>Accepting it links</h3>
          <ul aria-label="Accepting links">
            {links.map((l) => (
              <li key={`${l.kind}:${l.record_id}:${l.entry_id}`}>{displaySafe(l.text)}</li>
            ))}
          </ul>
          {item.links_more > 0 && <p className="review-hint">{`and ${item.links_more} more`}</p>}
        </div>
      )}

      {stale && (
        <p className="review-stale">
          {item.stale_reason === undefined
            ? "This proposal is stale: what it would change has changed since it was proposed. It can only be rejected."
            : `This proposal is stale: ${displaySafe(item.stale_reason)}. It can only be rejected.`}
        </p>
      )}
      {refusal !== null && (
        <p className="review-refusal" role="alert">
          <Clipped text={refusal} multiline />
        </p>
      )}

      <div className="review-actions">
        <button type="button" disabled={!acceptable} aria-keyshortcuts="A" onClick={onAccept}>
          Accept
        </button>
        {editable(item) && (
          <button type="button" disabled={!acceptable} aria-keyshortcuts="E" onClick={onEdit}>
            Accept and edit
          </button>
        )}
        <button type="button" disabled={!live} aria-keyshortcuts="R" onClick={onReject}>
          Reject
        </button>
        {rowsSource(item) !== null && (
          <button type="button" onClick={onOpenRows}>
            Open rows as a tab
          </button>
        )}
      </div>
    </section>
  );
}
