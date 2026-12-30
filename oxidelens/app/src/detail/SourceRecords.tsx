// The event records a row of a trace was read from, each with what the case has of it: a link to the event row, every
// row it could be, the row of an earlier run that a newer one replaced, or why there is none. The engine matches them (`source_records`); nothing is guessed here.
//
// The pane mounts one of these per row (`key`), so an answer for another row has nowhere to be drawn. A new case
// generation reads the first page again and keeps the old list up meanwhile.
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { isCmdError, newQueryId, queryCancel, sourceRecords } from "../api";
import { EVENT_RELATION } from "../contract/generated/limits";
import type { SourceRecord } from "../contract/generated/SourceRecord";
import { useShell } from "../shell/context";
import { displaySafe } from "../text";

/** How many records one page lists. */
const PAGE = 50;

const obsolete = (e: unknown) => isCmdError(e) && (e.code === "superseded" || e.code === "interrupted" || e.code === "no_case");

/** The record as the trace names it; a log or file as a whole by its name. */
function named(r: SourceRecord): string {
  if (r.found.kind === "log_only") return displaySafe(`${r.host} · ${r.channel === null ? `file ${r.file}` : `log ${r.channel}`}`);
  const event = `${r.channel ?? r.file}${r.event_id === null ? "" : ` ${r.event_id}`}`;
  const parts = [r.host, event, r.record_id === null ? null : `record ${r.record_id}`, r.time];
  return displaySafe(parts.filter((p) => p !== null).join(" · "));
}

/** `onOpen` goes to a row in its grid; `onShow` shows one here, as a row of a replaced run is in no grid. */
function Outcome({ record, onOpen, onShow }: { record: SourceRecord; onOpen(rowId: number): void; onShow(rowId: number): void }): ReactNode {
  const { found } = record;
  const name = named(record);
  const link = (rowId: number, text: string, open = onOpen) => (
    <button type="button" className="status-link" onClick={() => open(rowId)}>{text}</button>
  );
  const rows = (ids: number[], open = onOpen) =>
    ids.map((id, i) => <span key={id}>{i > 0 && ", "}{link(id, `row ${id.toLocaleString("en-US")}`, open)}</span>);
  const matching = (f: { row_ids: number[]; total: number }) =>
    f.total > f.row_ids.length
      ? `the first ${f.row_ids.length} of ${f.total.toLocaleString("en-US")} events that match: `
      : `${f.total} events match: `;
  const unchecked = <span title="The trace gives no time for this record. Record numbers start again when a log is cleared, so this can be another record."> · time not checked</span>;
  switch (found.kind) {
    case "row":
      return <>{link(found.row_id, name)}{!found.time_checked && unchecked}</>;
    case "several":
      return (
        <>
          {name}
          {!found.time_checked && unchecked}
          {` · ${matching(found)}`}
          {rows(found.row_ids)}
        </>
      );
    case "superseded":
      return (
        <>
          {name}
          {!found.time_checked && unchecked}
          {" · in an earlier run that a newer one replaced"}
          {found.total === 1 ? ": " : ` · ${matching(found)}`}
          {rows(found.row_ids, onShow)}
        </>
      );
    case "not_found":
      return `${name} · not found`;
    case "host_not_in_case":
      return `${name} · not in this case`;
    case "host_unclear": {
      const host = displaySafe(record.host);
      const hosts = found.hosts.map(displaySafe).join(", ");
      return found.hosts.length > 1
        ? `${name} · more than one host in this case could be ${host}: ${hosts}`
        : `${name} · ${hosts} in this case could be ${host} or another host`;
    }
    case "log_only":
      return name;
  }
}

export default function SourceRecords({ rowId, onShowRow }: { rowId: number; onShowRow(rowId: number): void }): ReactNode {
  const { change, openRow, reportError } = useShell();
  const { generation } = change;
  /** The records read, and the case generation they are of. */
  const [list, setList] = useState<{ items: SourceRecord[]; truncated: boolean; generation: number } | null>(null);
  const [failed, setFailed] = useState(false);
  /** Whether a read a button asked for is running. */
  const [busy, setBusy] = useState(false);
  /** The read whose answer is wanted; any other is dropped. */
  const wanted = useRef<string | null>(null);

  const stop = useCallback(() => {
    const id = wanted.current;
    wanted.current = null;
    if (id) void queryCancel([id]).catch(() => {});
  }, []);

  const read = useCallback(
    (offset: number) => {
      stop();
      const id = newQueryId();
      wanted.current = id;
      /** Whether this read is still the wanted one; it is over then. */
      const over = () => {
        if (wanted.current !== id) return false;
        wanted.current = null;
        setBusy(false);
        return true;
      };
      sourceRecords(rowId, PAGE, offset, "detail:sources", id).then(
        (page) => {
          if (!over()) return;
          setFailed(false);
          setList((l) => ({ items: offset === 0 || !l ? page.items : [...l.items, ...page.items], truncated: page.truncated, generation }));
        },
        (e: unknown) => {
          if (!over() || obsolete(e)) return;
          setFailed(true);
          reportError(e);
        },
      );
    },
    [rowId, generation, reportError, stop],
  );

  useEffect(() => {
    read(0);
    return stop;
  }, [read, stop]);

  const ask = (offset: number) => {
    setBusy(true);
    read(offset);
  };

  return (
    <section className="detail-section" aria-label="Source records">
      <h3>Source records</h3>
      {failed && (
        <p className="detail-note">
          The records could not be read.{" "}
          <button type="button" className="status-link" disabled={busy} onClick={() => ask(0)}>Try again</button>
        </p>
      )}
      {list === null ? (
        !failed && <p className="detail-note">Loading…</p>
      ) : list.items.length === 0 ? (
        <p className="detail-note">The trace names none.</p>
      ) : (
        <ul className="detail-entries source-records" role="list">
          {list.items.map((r, i) => (
            <li key={i}>
              <Outcome record={r} onOpen={(id) => openRow?.(EVENT_RELATION, id)} onShow={onShowRow} />
            </li>
          ))}
        </ul>
      )}
      {list?.truncated && (
        <button
          type="button"
          // The next page of a changed case does not follow a list of before the change. After a failure the first is due.
          disabled={busy || failed || list.generation !== generation}
          onClick={() => ask(list.items.length)}
        >
          Show more
        </button>
      )}
    </section>
  );
}
