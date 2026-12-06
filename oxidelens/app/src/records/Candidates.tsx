// The candidates panel the entry editor shows after M (or A): the accounts and IOCs the engine finds in the entry's
// evidence rows (`entry_candidates`: one read over every evidence row the entry has, not only the page the editor
// loaded), each offered for one click. They come 100 at a time in the order of their record keys; *Show more* reads
// the next page, the one after the last candidate shown. A record the case already has
// (`existing_id`) is linked; one it has not is created (`record_upsert`) and then linked. Nothing is added unless the
// analyst clicks, and a refusal is shown here, in place, never in a dialog.
import { useState, type ReactNode } from "react";
import { entryCandidates, recordLink, recordUpsert } from "../api";
import type { Candidate } from "../contract/generated/Candidate";
import type { CandidateKey } from "../contract/generated/CandidateKey";
import type { EntryLink } from "../contract/generated/EntryLink";
import type { RecordSpec } from "../contract/generated/RecordSpec";
import { useShell } from "../shell/context";
import { displaySafe } from "../text";
import { isStale, messageOf } from "./outcomes";
import { usePagedRead } from "./usePagedRead";

/** The candidate as one line: an account's `domain\name`, an IOC's type and value. Text from evidence. */
export const candidateText = (c: Candidate): string =>
  c.kind === "account" ? (c.domain !== null ? `${c.domain}\\${c.value}` : c.value) : `${c.ioc_type ?? "other"} ${c.value}`;
const kindWord = (c: Candidate): string => (c.kind === "account" ? "account" : "IOC");
/** Candidates a page (*Show more* reads the next). */
const CANDIDATES = 100;
/** Where a candidate stands among the entry's: what `entry_candidates` takes to read the page after it. */
const keyOf = (c: Candidate): CandidateKey => ({ kind: c.kind, ioc_type: c.ioc_type, value: c.value, domain: c.domain });

/** What `record_upsert` makes for a candidate the case does not have yet: its values as the engine read them. */
function specOf(c: Candidate): RecordSpec {
  if (c.kind === "account") {
    return { kind: "account", id: null, name: c.value, domain: c.domain, sid: c.sid, description: "", privilege: "unknown", note: "" };
  }
  return { kind: "ioc", id: null, ioc_type: c.ioc_type ?? "other", value: c.value, tool: null, attack_ids: [], note: "" };
}

export default function Candidates({
  entryId, links, slot,
}: {
  entryId: number;
  /** What the entry links now: a candidate already among them says so instead of offering itself. */
  links: EntryLink[];
  slot: string;
}): ReactNode {
  const { change, reportError, caseEpoch } = useShell();
  // Read per entry and write generation, a page at a time; a new key cancels the read in flight.
  const { read, showMore } = usePagedRead<Candidate>(
    `candidates:${entryId}`,
    change.generation,
    CANDIDATES,
    (limit, _offset, q, last) => entryCandidates(entryId, limit, last === undefined ? null : keyOf(last), slot, q),
    reportError,
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ entryId: number; text: string } | null>(null);

  const take = async (c: Candidate) => {
    if (busy) return;
    // "Create and link" is two writes. The link belongs to the case the click was in: once another case is open (the
    // case closed, or another entered, while the create ran), the same entry id there is another entry, so the link is
    // not written and nothing is drawn (final review I6).
    const epoch = caseEpoch?.() ?? 0;
    const holds = () => (caseEpoch?.() ?? 0) === epoch;
    setBusy(true);
    setError(null);
    try {
      const id = c.existing_id ?? (await recordUpsert(specOf(c))).id;
      if (!holds()) return;
      await recordLink(entryId, c.kind, id);
    } catch (e) {
      if (holds() && !isStale(e)) setError({ entryId, text: messageOf(e) });
    } finally {
      setBusy(false);
    }
  };

  const offers = read?.value?.items ?? [];
  const linked = (c: Candidate) => c.existing_id !== null && links.some((l) => l.kind === c.kind && l.id === c.existing_id);
  return (
    <section className="editor-section" aria-label="Candidates">
      <h3 className="editor-heading">Candidates · found in the evidence</h3>
      {read === null && <p className="form-hint">Reading the evidence…</p>}
      {read?.error !== undefined && <p className="form-error">{displaySafe(messageOf(read.error))}</p>}
      {read?.value !== undefined && offers.length === 0 && <p className="form-hint">No account or IOC found in the evidence.</p>}
      <ul className="editor-list">
        {offers.map((c, i) => {
          const text = displaySafe(candidateText(c));
          return (
            <li key={`${i}:${c.kind}:${c.column}`} className="editor-item">
              <span className="record-meta">{displaySafe(c.column)}</span>
              {linked(c) ? (
                <span>{`${kindWord(c)} ${text} · linked ✓`}</span>
              ) : (
                <button type="button" className="link-button" disabled={busy} onClick={() => void take(c)}>
                  {c.existing_id !== null ? `Link ${kindWord(c)} ${text}` : `Create and link ${kindWord(c)} ${text}`}
                </button>
              )}
            </li>
          );
        })}
      </ul>
      {read?.value?.truncated && (
        <button type="button" className="link-button" onClick={showMore}>
          Show more
        </button>
      )}
      {error !== null && error.entryId === entryId && <p className="form-error">{displaySafe(error.text)}</p>}
    </section>
  );
}
