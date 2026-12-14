// The selected item's run log: the last 256 KiB of its `run.log` (`processing_log_tail`). It is read when the item or
// its state changes, and every `LOG_POLL_MS` while the item runs and the tab is shown; the polling stops when the run
// ends, the tab is hidden or the view goes. Only the answer to the latest read for the item shown is drawn. The log is
// the suite's text: shown through `displaySafeMultiline`, so a control or bidi character in it cannot reorder a line.
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { isCmdError, processingLogTail } from "../api";
import { displaySafeMultiline } from "../text";

/** How often a running item's log is re-read. */
export const LOG_POLL_MS = 1000;

export default function LogView({ id, running, hasDir, active }: { id: number; running: boolean; hasDir: boolean; active: boolean }) {
  const [log, setLog] = useState<{ id: number; text: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const box = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    if (!active || !hasDir) return;
    let live = true;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const read = () => {
      timer = null;
      processingLogTail(id).then(
        (text) => {
          if (!live) return;
          setLog({ id, text });
          setError(null);
        },
        (e) => {
          // The item was removed or the case closed under the read: the queue's own re-read says so.
          if (!live || (isCmdError(e) && (e.code === "not_found" || e.code === "no_case"))) return;
          setError(isCmdError(e) ? e.message : String(e));
        },
      ).finally(() => {
        if (live && running) timer = setTimeout(read, LOG_POLL_MS);
      });
    };
    read();
    return () => {
      live = false;
      if (timer !== null) clearTimeout(timer);
    };
  }, [id, running, hasDir, active]);

  const text = log !== null && log.id === id ? log.text : "";
  // The newest lines are the ones worth seeing: keep the view at the bottom as the log grows.
  useLayoutEffect(() => {
    if (box.current) box.current.scrollTop = box.current.scrollHeight;
  }, [text]);

  return (
    <div className="proc-log">
      <h3 className="proc-subtitle">Log</h3>
      {error !== null && <p className="proc-error" role="alert">{displaySafeMultiline(error)}</p>}
      {/* A read-only text area: it scrolls, and the keyboard can reach it, select and copy (the escaped text). */}
      <textarea
        ref={box} className="proc-log-text" aria-label="Run log" readOnly rows={14} wrap="soft"
        value={hasDir ? (text === "" ? "Nothing logged yet." : displaySafeMultiline(text)) : "The log starts when the run does."}
      />
    </div>
  );
}
