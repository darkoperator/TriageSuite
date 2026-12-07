// The Review tab (rulings S6–S9), pinned after the four sheets and titled `Review · n`: what agents added or proposed,
// waiting for the analyst. The queue as the engine lists it (oldest first), narrowed by kind and agent (the engine
// filters); the selected item's detail (`ReviewItem`); and the keys that decide it, inactive while a text field has
// focus or with Ctrl, Alt or Meta held:
//
//   ↑ ↓  select          A  accept, then the next item is selected
//   E    accept and edit: an entry or record is accepted and its editor opens in the right pane; a proposal's editor
//        opens pre-filled with the agent's values, and saving accepts it with the analyst's
//   R    reject
//
// No dialog: a refusal is shown under its item, in the engine's words. The tab's whole run (reads, selection,
// decisions, refusals, the editor) is the machine in `lifecycle.ts`; this screen sends it events and draws its state.
// The queue is read while the tab is shown, again each time it is shown, and on every `case-changed` that can move it
// (`REVIEW_KINDS`, ruling R10-1). Its counts, for the title and the kind filter, are read whether it is shown or not.
// The side panel holds the editor E opens and, under it, the session's agent activity (`ActivityPanel`).
import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { newQueryId } from "../api";
import type { RecordKind } from "../contract/generated/RecordKind";
import type { ReviewCounts } from "../contract/generated/ReviewCounts";
import type { ReviewKind } from "../contract/generated/ReviewKind";
import type { ReviewRef } from "../contract/generated/ReviewRef";
import type { JsonValue } from "../contract/generated/serde_json/JsonValue";
import EntryEditor from "../records/EntryEditor";
import RecordEditor from "../records/RecordEditor";
import { useShell } from "../shell/context";
import { isTypingTarget } from "../shell/keys";
import type { TabBodyProps } from "../shell/slots";
import { useCaseChanged } from "../shell/useCaseChanged";
import { displaySafe } from "../text";
import ActivityPanel from "./ActivityPanel";
import { acceptLive, actionsLive, drawnIsCurrent, drawnItem, drawnOf, keyOf, type Filters } from "./lifecycle";
import { Clipped, ProposalEditor } from "./ProposalDiff";
import ReviewItem, { agentName, editable, itemName, rowsSource } from "./ReviewItem";
import { movesQueue, useReviewCounts, useReviewQueue } from "./useReview";
import "./review.css";

const SLOT = "review";
const PANE_TITLE = "Accept and edit";

/** The kind filter's buttons, each with the count the engine gives it. */
const KINDS: readonly { kind: ReviewKind | null; label: string; count(c: ReviewCounts): number }[] = [
  { kind: null, label: "All", count: (c) => c.total },
  { kind: "entry", label: "Entries", count: (c) => c.entries },
  { kind: "record", label: "Records", count: (c) => c.records },
  { kind: "batch", label: "Batches", count: (c) => c.batches },
  { kind: "proposal", label: "Proposals", count: (c) => c.proposals },
];

/** The record a record item names: its id's letter is the engine's (`H-1` a host, `A-1` an account, `I-1` an IOC). */
const RECORD_OF: Record<string, RecordKind> = { H: "host", A: "account", I: "ioc" };
const recordOf = (ref: ReviewRef): { kind: RecordKind; id: number } | null => {
  const kind = RECORD_OF[ref.id.slice(0, 1)];
  return kind === undefined ? null : { kind, id: Number(ref.id.slice(2)) };
};

/** The tab's title: the number waiting, once the engine has said. */
export const reviewTitle = (counts: ReviewCounts | null): string => (counts === null ? "Review" : `Review · ${counts.total}`);

export default function ReviewTab({ tab, active }: TabBodyProps): ReactNode {
  const { summary, reportError, renameTab, openScoped, setRightPane } = useShell();
  const { state, send } = useReviewQueue(`${SLOT}:queue`, reportError);

  // ---- what is read -----------------------------------------------------------------------------------------------
  const [kind, setKind] = useState<ReviewKind | null>(null);
  const [agent, setAgent] = useState("");
  const filters: Filters = useMemo(() => ({ kind, agent: agent === "" ? null : agent }), [kind, agent]);
  const latest = useRef(filters);
  useEffect(() => {
    latest.current = filters;
  });
  // Shown, or a filter changed while shown: the queue is read (again).
  useEffect(() => {
    if (active) send({ type: "read", id: newQueryId(), filters: latest.current });
  }, [active, filters, send]);
  // A change that can move the queue: its counts are read again, and the queue too while the tab is shown (else when
  // it is next shown).
  const [generation, setGeneration] = useState(0);
  const activeRef = useRef(active);
  useEffect(() => {
    activeRef.current = active;
  });
  useCaseChanged((e) => {
    if (!movesQueue(e.kinds)) return;
    setGeneration((g) => g + 1);
    if (activeRef.current) send({ type: "case-changed", id: newQueryId() });
  });
  const counts = useReviewCounts(summary.case_id, generation, `${SLOT}:counts`, reportError);
  const title = reviewTitle(counts);
  useEffect(() => {
    renameTab?.(tab.id, title);
  }, [renameTab, tab.id, title]);

  // ---- what is drawn ------------------------------------------------------------------------------------------------
  const drawn = drawnOf(state);
  const items = useMemo(() => drawn?.items ?? [], [drawn]);
  const selectedKey = state.selected;
  const selected = drawnItem(state, selectedKey);
  const current = drawnIsCurrent(state);
  const live = actionsLive(state, selectedKey);
  const acceptable = acceptLive(state, selectedKey);

  // ---- deciding -----------------------------------------------------------------------------------------------------
  const accept = (edit: boolean) => {
    if (selectedKey === null || selected === null) return;
    // A mark batch has no editor: E offers nothing on it, rather than accepting under a label it does not do.
    if (edit && !editable(selected)) return;
    if (edit && selected.item.kind === "proposal") send({ type: "edit-proposal", key: selectedKey });
    else send({ type: "decide", key: selectedKey, accept: true, edit, edited: null });
  };
  const reject = () => {
    if (selectedKey !== null) send({ type: "decide", key: selectedKey, accept: false, edit: false, edited: null });
  };
  const openRows = () => {
    if (selected === null) return;
    const source = rowsSource(selected);
    if (source === null) return;
    const name = "entry" in source ? selected.item.id : `batch ${selected.item.id}`;
    openScoped({ id: `review-rows:${keyOf(selected.item)}`, kind: "merged", relation: null, title: `Rows of ${name}`, merged: { source } });
  };

  const onKeyDown = (e: KeyboardEvent<HTMLElement>) => {
    if (e.ctrlKey || e.altKey || e.metaKey || isTypingTarget(e.target)) return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") send({ type: "move", delta: e.key === "ArrowDown" ? 1 : -1 });
    else if (e.key === "a" || e.key === "A") accept(false);
    else if (e.key === "e" || e.key === "E") accept(true);
    else if (e.key === "r" || e.key === "R") reject();
    else return;
    e.preventDefault();
  };

  // Focus follows the selection while it is in the queue (or was on an item a re-read took away), so the keys keep
  // acting on what is shown as selected.
  const list = useRef<HTMLUListElement>(null);
  useEffect(() => {
    const l = list.current;
    if (!active || !l || selectedKey === null) return;
    const focus = document.activeElement;
    if (focus !== null && focus !== document.body && !l.contains(focus)) return;
    [...l.querySelectorAll<HTMLElement>("[data-key]")].find((b) => b.getAttribute("data-key") === selectedKey)?.focus();
  }, [active, selectedKey, items]);

  // ---- the right pane -----------------------------------------------------------------------------------------------
  const editing = state.editing;
  const closeEditor = useCallback(() => send({ type: "close-editor" }), [send]);
  const editingKey = editing === null ? null : keyOf(editing);
  const editingAcceptable = acceptLive(state, editingKey);
  const editingRefusal = state.refusal !== null && state.refusal.key === editingKey ? state.refusal.text : null;
  // Focus moves with the analyst into the editor E opened: each editor takes it once its item is read.
  const paneNode = useMemo(() => {
    if (editing === null) {
      return <p className="pane-empty">E accepts the selected entry or record and edits it here; a proposal is edited here before it is accepted.</p>;
    }
    if (editing.kind === "entry") {
      return <EntryEditor key={editing.id} entryId={Number(editing.id.slice(2))} slot={`${SLOT}:editor`} focusOnOpen onBack={closeEditor} backLabel="Close" />;
    }
    if (editing.kind === "record") {
      const record = recordOf(editing);
      if (record === null) return null;
      return (
        <RecordEditor key={editing.id} kind={record.kind} id={record.id} slot={`${SLOT}:editor`} focusOnOpen onDeleted={closeEditor} onMerged={closeEditor} />
      );
    }
    const key = keyOf(editing);
    return (
      <ProposalEditor
        key={editing.id}
        id={Number(editing.id)}
        slot={`${SLOT}:editor`}
        busy={!editingAcceptable}
        refusal={editingRefusal}
        onSave={(edited: JsonValue) => send({ type: "decide", key, accept: true, edit: false, edited })}
        onClose={closeEditor}
      />
    );
  }, [editing, editingAcceptable, editingRefusal, closeEditor, send]);
  // Under the editor, the agent activity of this session (ruling S10): it stays mounted while the editor changes.
  useEffect(() => {
    if (!active) return;
    setRightPane(
      <>
        {paneNode}
        <ActivityPanel />
      </>,
      PANE_TITLE,
    );
    return () => setRightPane(null);
  }, [active, paneNode, setRightPane]);

  // ---- drawing ------------------------------------------------------------------------------------------------------
  const life = state.life;
  const status =
    life.phase === "refused"
      ? `The queue could not be read: ${life.run.error ?? ""}`
      : !current && drawn !== null
        ? "Reading the queue again…"
        : drawn === null
          ? "Reading the queue…"
          : drawn.truncated
            ? `The first ${items.length.toLocaleString("en-US")} items; more wait. Decide some to see the rest.`
            : null;

  return (
    <div className="review-tab" role="group" aria-label="Review" tabIndex={-1} onKeyDown={onKeyDown}>
      <div className="sheet-bar review-bar">
        <div className="review-kinds" role="group" aria-label="Kind">
          {KINDS.map((k) => (
            <button key={k.label} type="button" aria-pressed={kind === k.kind} onClick={() => setKind(k.kind)}>
              {k.label}
              {counts !== null && <span className="review-count">{` ${k.count(counts)}`}</span>}
            </button>
          ))}
        </div>
        <input
          type="search"
          className="sheet-search"
          aria-label="Agent"
          placeholder="agent"
          value={agent}
          onChange={(e) => setAgent(e.target.value)}
        />
      </div>
      <div className="review-body">
        <div className="review-queue">
          {status !== null && (
            <p className={life.phase === "refused" ? "status-error" : "review-hint"} role="status">
              {displaySafe(status)}
            </p>
          )}
          <ul ref={list} aria-label="Review queue">
            {items.map((it) => {
              const key = keyOf(it.item);
              const isSelected = key === selectedKey;
              return (
                <li key={key}>
                  <button
                    type="button"
                    className={isSelected ? "review-row review-row-selected" : "review-row"}
                    data-key={key}
                    aria-current={isSelected ? "true" : undefined}
                    tabIndex={isSelected || (selectedKey === null && it === items[0]) ? 0 : -1}
                    onClick={() => send({ type: "select", key })}
                  >
                    <span className="review-kind">{itemName(it)}</span>
                    <span className="review-row-title">
                      <Clipped text={it.title} />
                    </span>
                    <span className="review-row-meta">
                      <span className="agent-words">{displaySafe(agentName(it.agent))}</span>
                      {` · ${it.at_shown}`}
                      {it.state === "stale" && <span className="review-stale-badge"> · stale</span>}
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
          {drawn !== null && items.length === 0 && current && <p className="pane-empty">Nothing waits for review here.</p>}
        </div>
        <div className="review-detail">
          {selected === null ? (
            <p className="pane-empty">{items.length === 0 ? "" : "Select an item to review it."}</p>
          ) : (
            <ReviewItem
              key={selectedKey}
              item={selected}
              active={active}
              slot={`${SLOT}:item`}
              refusal={state.refusal !== null && state.refusal.key === selectedKey ? state.refusal.text : null}
              live={live}
              acceptable={acceptable}
              onAccept={() => accept(false)}
              onEdit={() => accept(true)}
              onReject={reject}
              onOpenRows={openRows}
            />
          )}
        </div>
      </div>
    </div>
  );
}

