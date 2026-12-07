// The activity panel (ruling S10), in the Review tab's side panel: every request the bridge answered this window
// session, newest at the bottom, live. The app keeps the last `MAX_ACTIVITY` (500) in memory; the panel reads them when
// it is shown, then adds each row `agent-activity` announces. An announcement that comes while the log is being read
// may or may not be in that read, so the log is read again; after that, a row the read already held is not added twice.
// The app shows each time on the display zone's clock as it is now, so a `case-changed` naming `display_zone` reads the
// log again (the rows read last stay up meanwhile). Failing to listen is reported, and the log is still read.
//
// Each row: the time the app showed it at (`at_shown`, on the display zone's clock: the front end converts nothing), who
// ran it, the command, the exit code and the ms, then the arguments. The arguments can hold evidence text, so they are
// untrusted: drawn as text through `displaySafe`, cut at `SHOWN_CHARS` (300) with an ellipsis and the whole as a
// tooltip. An agent's request is in the agent colour; an analyst's (or one with no actor) is labelled as such, without it.
import { useEffect, useRef, useState, type ReactNode } from "react";
import { activityList, onAgentActivity } from "../api";
import type { ActivityRow } from "../contract/generated/ActivityRow";
import { isStale } from "../records/outcomes";
import { useShell } from "../shell/context";
import { useCaseChanged } from "../shell/useCaseChanged";
import { displaySafe } from "../text";
import { Clipped } from "./ProposalDiff";

/** The rows the app keeps (`activity.rs` `MAX_ACTIVITY`); the panel keeps as many. */
export const MAX_ACTIVITY = 500;

type Shown = { seq: number; row: ActivityRow };

const same = (a: ActivityRow, b: ActivityRow): boolean => JSON.stringify(a) === JSON.stringify(b);

/**
 * The app's log, then each announced row; newest last, at most `MAX_ACTIVITY`. Read again at each `version`. Null until
 * the log is first read.
 */
function useActivity(version: number, onError: (e: unknown) => void): Shown[] | null {
  const [rows, setRows] = useState<Shown[] | null>(null);
  const errorRef = useRef(onError);
  useEffect(() => {
    errorRef.current = onError;
  });
  useEffect(() => {
    let live = true;
    let seq = 0;
    let read = false;
    let missed = false;
    const number = (row: ActivityRow): Shown => ({ seq: seq++, row });
    const readLog = () => {
      activityList(MAX_ACTIVITY).then(
        (listed) => {
          if (!live) return;
          if (missed) {
            missed = false;
            readLog();
            return;
          }
          read = true;
          setRows(listed.map(number));
        },
        (e: unknown) => {
          if (live && !isStale(e)) errorRef.current(e);
        },
      );
    };
    let stop: (() => void) | null = null;
    // Listening first, then reading: no row falls between the two.
    void onAgentActivity((row) => {
      if (!live) return;
      if (!read) {
        missed = true;
        return;
      }
      setRows((had) => {
        const now = had ?? [];
        // Logged just before the read answered, announced just after: already listed.
        if (now.slice(-8).some((s) => same(s.row, row))) return now;
        return [...now, number(row)].slice(-MAX_ACTIVITY);
      });
    }).then(
      (s) => {
        if (!live) {
          s();
          return;
        }
        stop = s;
        readLog();
      },
      (e: unknown) => {
        if (!live) return;
        errorRef.current(e);
        readLog();
      },
    );
    return () => {
      live = false;
      stop?.();
    };
  }, [version]);
  return rows;
}

export default function ActivityPanel(): ReactNode {
  const { reportError } = useShell();
  const [zoneMoves, setZoneMoves] = useState(0);
  useCaseChanged((e) => {
    if (e.kinds.includes("display_zone")) setZoneMoves((n) => n + 1);
  });
  const rows = useActivity(zoneMoves, reportError);
  // The newest row is at the bottom: the list follows it as rows arrive.
  const list = useRef<HTMLUListElement>(null);
  useEffect(() => {
    const l = list.current;
    if (l !== null) l.scrollTop = l.scrollHeight;
  }, [rows]);

  return (
    <section className="activity" aria-label="Agent activity">
      <h3>Agent activity · this session</h3>
      {rows === null ? (
        <p className="pane-empty">Reading the activity…</p>
      ) : rows.length === 0 ? (
        <p className="pane-empty">No requests this session.</p>
      ) : (
        <ul ref={list} className="activity-list" role="list">
          {rows.map(({ seq, row }) => (
            <li key={seq} className="activity-row">
              <span className="activity-head">
                <span className="activity-time">{row.at_shown}</span>
                <Clipped className={row.agent ? "activity-actor agent-words" : "activity-actor"} text={row.actor} />
                <span className="activity-command">{displaySafe(row.command)}</span>
                <span className={row.exit === 0 ? "activity-exit" : "activity-exit activity-failed"}>{`exit ${row.exit}`}</span>
                <span className="activity-ms">{`${row.ms.toLocaleString("en-US")} ms`}</span>
                {row.wrote && <span className="activity-wrote">wrote</span>}
              </span>
              <Clipped className={row.agent ? "activity-args agent-words" : "activity-args"} text={row.args} />
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
