// A proposal as the Review tab shows it: each field it would change, before and after, in two columns (`ProposalDiff`),
// and Accept and edit's editor in the right pane, pre-filled with the agent's `after` (`ProposalEditor`). Both read the
// proposal from the engine (`proposal_show`). `before` and `after` are drawn as the engine gave them: the engine chose
// which fields a proposal holds, and the window compares nothing. `after` is the agent's words, and `before` is case
// text, so every value is untrusted text, cut by the same rule as the agent's reason.
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { proposalShow } from "../api";
import type { Proposal } from "../contract/generated/Proposal";
import type { JsonValue } from "../contract/generated/serde_json/JsonValue";
import { reportFailure } from "../records/outcomes";
import { useCaseRead } from "../records/useCaseRead";
import { useShell } from "../shell/context";
import { clipSafe, displaySafe } from "../text";

/** How many characters of one agent text (a reason, a value) are drawn; the rest is in its tooltip. */
export const SHOWN_CHARS = 300;

/** Untrusted text, drawn safe and cut at `SHOWN_CHARS` with an ellipsis; the whole of it is the tooltip when cut. */
export function Clipped({ text, multiline = false, className, testId }: { text: string; multiline?: boolean; className?: string; testId?: string }) {
  const c = clipSafe(text, SHOWN_CHARS, multiline);
  return (
    <span className={className} title={c.cut ? c.whole : undefined} data-testid={testId}>
      {c.shown}
    </span>
  );
}

type Fields = { [key: string]: JsonValue };
const fieldsOf = (v: JsonValue): Fields => (typeof v === "object" && v !== null && !Array.isArray(v) ? v : {});

/** One value of a proposal's fields: a text as it is, nothing as an em dash, anything else as its JSON text. */
function Value({ v }: { v: JsonValue | undefined }) {
  if (v === undefined || v === null) return <span className="review-none">—</span>;
  return <Clipped text={typeof v === "string" ? v : JSON.stringify(v)} multiline={typeof v === "string"} />;
}

/** Proposal `id` as the engine reads it now, re-read at each `generation`; null while it is read or when it failed. */
function useProposal(id: number, active: boolean, slot: string): Proposal | null {
  const { change, reportError } = useShell();
  const read = useCaseRead<Proposal>(active ? `proposal:${id}` : null, change.generation, (next) => proposalShow(id, slot, next()), reportError);
  useEffect(() => {
    if (read?.error !== undefined) reportFailure(read.error, reportError);
  }, [read, reportError]);
  return read?.value ?? null;
}

/** The change proposal `id` asks for: a line per field, before and after. */
export function ProposalDiff({ id, active, slot }: { id: number; active: boolean; slot: string }): ReactNode {
  const proposal = useProposal(id, active, slot);
  if (proposal === null) return <p className="pane-empty">Reading the proposal…</p>;
  const before = fieldsOf(proposal.before);
  const after = fieldsOf(proposal.after);
  const names = [...Object.keys(after), ...Object.keys(before).filter((k) => !(k in after))];
  return (
    <table className="review-diff" aria-label="Proposed change">
      <thead>
        <tr>
          <th scope="col">Field</th>
          <th scope="col">Before</th>
          <th scope="col">After</th>
        </tr>
      </thead>
      <tbody>
        {names.map((name) => (
          <tr key={name}>
            <td className="review-field">
              <Clipped text={name} />
            </td>
            <td>
              <Value v={before[name]} />
            </td>
            <td className="agent-words">
              <Value v={after[name]} />
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/**
 * Accept and edit of proposal `id`: a field for each text value of its `after`, pre-filled with the agent's words;
 * values that are not text are kept as proposed. Saving hands `onSave` the whole `after` with the analyst's text in
 * place; the engine checks it and applies it as the analyst's own edit, or refuses (a proposal that takes no edited
 * values, a value that does not hold), which the tab shows under the item and here.
 */
export function ProposalEditor({
  id, slot, busy, refusal, onSave, onClose,
}: {
  id: number;
  slot: string;
  /** A decision runs, or the item cannot be accepted now: Save is off. */
  busy: boolean;
  refusal: string | null;
  onSave(edited: JsonValue): void;
  onClose(): void;
}): ReactNode {
  const proposal = useProposal(id, true, slot);
  // Filled once, from the proposal as first read: a re-read does not overwrite what the analyst typed.
  const [form, setForm] = useState<Record<string, string> | null>(null);
  if (proposal !== null && form === null) {
    const texts: Record<string, string> = {};
    for (const [k, v] of Object.entries(fieldsOf(proposal.after))) if (typeof v === "string") texts[k] = v;
    setForm(texts);
  }
  const first = useRef<HTMLTextAreaElement>(null);
  const loaded = form !== null;
  useEffect(() => {
    if (loaded) first.current?.focus();
  }, [loaded]);
  if (proposal === null || form === null) return <p className="pane-empty">Reading the proposal…</p>;
  const names = Object.keys(form);
  const save = (e: FormEvent) => {
    e.preventDefault();
    if (busy) return;
    onSave({ ...fieldsOf(proposal.after), ...form });
  };
  return (
    <form className="review-editor" aria-label={`Edit proposal ${id}`} onSubmit={save}>
      <p className="review-hint">
        {`${proposal.kind} on ${proposal.target_kind} ${proposal.target_id}: the agent's values, yours to change before you accept.`}
      </p>
      {names.length === 0 && <p className="review-hint">This proposal has no text to edit.</p>}
      {names.map((name, ix) => (
        <label key={name} className="review-edit-field">
          <span>{displaySafe(name)}</span>
          <textarea
            ref={ix === 0 ? first : undefined}
            rows={2}
            value={form[name]}
            onChange={(e) => setForm({ ...form, [name]: e.target.value })}
          />
        </label>
      ))}
      {refusal !== null && (
        <p className="review-refusal" role="status">
          <Clipped text={refusal} multiline />
        </p>
      )}
      <div className="review-actions">
        <button type="submit" disabled={busy}>
          Accept with these values
        </button>
        <button type="button" onClick={onClose}>
          Close
        </button>
      </div>
    </form>
  );
}
