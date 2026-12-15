// A yes-or-no question the shell asks before an action that stops the processing queue (ruling P13): quitting while a
// run is in progress, closing the case while the queue works. Focus moves to the safe answer when it opens and back
// when it closes; Tab stays inside; Escape is the safe answer. While the action is under way (`pending`) the dialog
// says so and takes no more answers, so a slow quit does not look frozen.
import { useEffect, useRef, type KeyboardEvent } from "react";
import { trapTab, useDialogFocus } from "../grid/dialogFocus";
import "./processing.css";

export interface ConfirmDialogProps {
  title: string;
  body: string;
  /** The answer that goes ahead (it stops the run). */
  confirm: string;
  /** The answer that leaves things as they are: the one focused first. */
  keep: string;
  /** What the dialog says while the action it confirmed is under way; `null` when nothing is. */
  pending: string | null;
  /** Why the action cannot go ahead now (another change to the case is running): the confirm is off and this is said;
   *  the safe answer still works. `null` or absent when it can. */
  blocked?: string | null;
  onConfirm(): void;
  onKeep(): void;
}

export default function ConfirmDialog({ title, body, confirm, keep, pending, blocked = null, onConfirm, onKeep }: ConfirmDialogProps) {
  const box = useRef<HTMLDivElement>(null);
  useDialogFocus(box);
  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "Escape" && pending === null) {
      e.preventDefault();
      onKeep();
    } else trapTab(e, box.current);
  };
  const busy = pending !== null;
  // The buttons are disabled while the action is under way: focus stays in the dialog rather than falling to the page.
  useEffect(() => {
    if (busy) box.current?.focus();
  }, [busy]);
  return (
    <div className="modal-scrim">
      <div
        ref={box} className="proc-confirm" role="alertdialog" aria-modal="true" aria-labelledby="proc-confirm-title"
        aria-describedby="proc-confirm-body" aria-busy={busy} tabIndex={-1} onKeyDown={onKeyDown}
      >
        <h2 id="proc-confirm-title" className="proc-confirm-title">{title}</h2>
        <p id="proc-confirm-body">{body}</p>
        {busy && <p className="proc-confirm-pending" role="status">{pending}</p>}
        {!busy && blocked !== null && <p className="proc-confirm-pending" role="status">{blocked}</p>}
        <div className="proc-confirm-buttons">
          <button type="button" disabled={busy} onClick={onKeep}>{keep}</button>
          <button type="button" className="proc-danger" disabled={busy || blocked !== null} onClick={onConfirm}>{confirm}</button>
        </div>
      </div>
    </div>
  );
}
