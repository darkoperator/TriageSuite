// The agent chip in the top bar (ruling S11):
//
//   agent: <name> · working     while an agent's request runs, or within 10 s of one
//   agent: <name> · idle        after that
//   · n to review               whenever the review queue holds items (alone when no agent has come)
//
// Hidden while no agent has made a request this session and nothing waits. A click shows the Review tab. The app
// decides `working` and `idle` (`bridge_status`, from its activity log): the chip asks it on open, again on each
// `agent-activity`, and every `POLL_MS`, since a request that is still running announces nothing. The count is the
// queue's (`review_counts`), read again on the same `case-changed` kinds the Review tab follows (ruling R10-1).
//
// The agent's name is the agent's words (a label it chose): drawn through `displaySafe` and cut at `CHIP_NAME_CHARS`
// with an ellipsis, the whole as a tooltip. The agent colour is the chip's own (`.agent-chip`).
import { useEffect, useRef, useState, type ReactNode } from "react";
import { bridgeStatus, isCmdError, onAgentActivity } from "../api";
import type { BridgeStatus } from "../contract/generated/BridgeStatus";
import { isStale } from "../records/outcomes";
import { movesQueue, useReviewCounts } from "../review/useReview";
import { clipSafe } from "../text";
import { useCaseChanged } from "./useCaseChanged";

/** How many characters of the agent's name the chip shows. */
export const CHIP_NAME_CHARS = 16;
/** How often the chip asks the app whether an agent works. */
export const POLL_MS = 2_000;

/** The app's bridge status, asked on mount, on every `agent-activity` and every `POLL_MS`; null until it answers. */
function useBridgeStatus(onError: (e: unknown) => void): BridgeStatus | null {
  const [status, setStatus] = useState<BridgeStatus | null>(null);
  const errorRef = useRef(onError);
  useEffect(() => {
    errorRef.current = onError;
  });
  useEffect(() => {
    let live = true;
    let asked = 0;
    // Only the newest question's answer counts, whether it answers or fails: an older one that comes back late says
    // less than what is shown. A stopped question (`superseded`, `interrupted`) is no error and leaves the last answer
    // up; `no_case` is no error either, and leaves nothing: no case, no bridge.
    const read = () => {
      const n = ++asked;
      bridgeStatus().then(
        (s) => {
          if (live && n === asked) setStatus(s);
        },
        (e: unknown) => {
          if (!live || n !== asked) return;
          if (isCmdError(e) && e.code === "no_case") setStatus(null);
          else if (!isStale(e)) errorRef.current(e);
        },
      );
    };
    read();
    const timer = setInterval(read, POLL_MS);
    let stop: (() => void) | null = null;
    // Not listening is reported; the poll still follows the app.
    onAgentActivity(() => read()).then(
      (s) => {
        if (live) stop = s;
        else s();
      },
      (e: unknown) => {
        if (live) errorRef.current(e);
      },
    );
    return () => {
      live = false;
      clearInterval(timer);
      stop?.();
    };
  }, []);
  return status;
}

export default function AgentChip({ caseId, onOpenReview, onError }: {
  caseId: string;
  /** Shows the Review tab. */
  onOpenReview(): void;
  onError(e: unknown): void;
}): ReactNode {
  const status = useBridgeStatus(onError);
  const [generation, setGeneration] = useState(0);
  useCaseChanged((e) => {
    if (movesQueue(e.kinds)) setGeneration((g) => g + 1);
  });
  const counts = useReviewCounts(caseId, generation, "chip:counts", onError);

  const name = status?.agent_working ?? status?.last_agent ?? null;
  const waiting = counts?.total ?? 0;
  if (name === null && waiting === 0) return null;
  const shown = name === null ? null : clipSafe(name, CHIP_NAME_CHARS);
  const review = waiting > 0 ? `${waiting.toLocaleString("en-US")} to review` : null;
  return (
    <button type="button" className="agent-chip" onClick={onOpenReview}>
      {shown !== null && (
        <>
          {"agent: "}
          <span className="agent-chip-name" title={shown.cut ? shown.whole : undefined}>
            {shown.shown}
          </span>
          {` · ${status?.agent_working != null ? "working" : "idle"}`}
        </>
      )}
      {review !== null && (shown !== null ? ` · ${review}` : review)}
    </button>
  );
}
