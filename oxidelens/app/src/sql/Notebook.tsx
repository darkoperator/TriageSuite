// The notebook pane: the right pane of the SQL tab (screen 05). Two lists, as `notebook_list` gives them: "Triage starter ·
// shipped with the app" (read-only; *Copy to this case* makes the case its own copy) and "This case", the case's queries
// by position, an agent's labelled "agent" in the agent colour. Each query's placeholders (the engine's `params`) are
// shown beside it in the accent.
//
// A click on a query loads its text into this SQL tab, or into a new one when this tab holds text that is not saved, so
// typed text is never lost; nothing is run. A case query is renamed inline, edited (the editor's text saved over it, once
// asked), moved up and down (also Alt+↑ and Alt+↓ on the focused query; focus follows it) and removed (once asked); *+ new*
// saves the editor's text under a title. The analyst may do all of it to any case query, an agent's too: only an agent's
// own attempt through the CLI is refused, and that is the engine's rule. *Export…* and *Import…* go through the save and
// open dialogs (`notebookFile.ts`); an import's report lists each query it skipped with the engine's reason.
//
// Every rule is the engine's: a title, a text or a file it refuses is shown in its words where it was asked. The list is
// read again after each `case-changed` that names `notebook`, and the list drawn stays until the new answer arrives. An
// answer for a case left behind is not drawn. Every text from the case goes through `displaySafe`.
import { useCallback, useEffect, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { notebookAdd, notebookEdit, notebookList, notebookMove, notebookRemove } from "../api";
import type { ImportReport } from "../contract/generated/ImportReport";
import type { NotebookQuery } from "../contract/generated/NotebookQuery";
import { addedBy } from "../records/EntryEditor";
import { isStale, messageOf } from "../records/outcomes";
import RecordDialog from "../records/RecordDialog";
import { useCaseRead } from "../records/useCaseRead";
import { useShell } from "../shell/context";
import { displaySafe, displaySafeMultiline } from "../text";
import { exportNotebook, importNotebook, importSummary, type FileOutcome } from "./notebookFile";

/** What the pane asks of the SQL tab it is the right pane of. */
export interface NotebookHost {
  /** The editor's text now. */
  text(): string;
  /**
   * Whether the editor holds text that is not saved: any text but the one it last loaded from or saved to the notebook
   * (typed, or what the tab opened with from a stack or a result).
   */
  unsaved(): boolean;
  /** Puts `sql` in the editor in place of its text, not run; that text counts as saved. */
  load(sql: string): void;
  /** The editor's text `sql` was just saved to the notebook. */
  saved(sql: string): void;
  /** Whether the analyst just asked to come back to the notebook, so it should take focus; asking clears the request. */
  takeFocus(): boolean;
}

/** A rise for each `case-changed` that names `notebook` (`change.kinds` holds every kind since the last render). */
function useNotebookEpoch(change: { generation: number; kinds: string[] }): number {
  const [seen, setSeen] = useState({ generation: change.generation, epoch: 0 });
  if (seen.generation === change.generation) return seen.epoch;
  const epoch = change.kinds.includes("notebook") ? seen.epoch + 1 : seen.epoch;
  setSeen({ generation: change.generation, epoch });
  return epoch;
}

const paramsOf = (q: NotebookQuery) => q.params.map((p) => `[${displaySafe(p)}]`).join(" ");

/** A question asked once before a write: the editor's text over a query, or a query removed. */
type Asking = { kind: "edit"; query: NotebookQuery; sql: string } | { kind: "remove"; query: NotebookQuery; neighbour: string | null };

/** Where focus goes once the list is drawn again: the query with `key`, after the list `after` is replaced (null: now). */
type FocusWanted = { key: string; after: NotebookQuery[] | null };

export default function Notebook({ host, slot }: { host: NotebookHost; slot: string }): ReactNode {
  const { summary, change, reportError, openSql, caseEpoch } = useShell();
  const epoch = useNotebookEpoch(change);
  const read = useCaseRead<NotebookQuery[]>(`notebook:${summary.case_id}`, epoch, (next) => notebookList(slot, next()), reportError);
  const list = read?.value ?? null;
  const starter = list?.filter((q) => q.set === "starter") ?? [];
  const own = list?.filter((q) => q.set === "case") ?? [];

  // A write's answer belongs to the case and the pane it was asked in.
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const holder = useCallback(() => {
    const at = caseEpoch?.() ?? 0;
    return () => mounted.current && (caseEpoch?.() ?? 0) === at;
  }, [caseEpoch]);

  const [note, setNote] = useState<{ text: string; error: boolean } | null>(null);
  const [report, setReport] = useState<ImportReport | null>(null);
  const show = (o: FileOutcome) => {
    if (o.kind === "imported") {
      setNote(null);
      setReport(o.report);
    } else {
      setReport(null);
      setNote({ text: o.text, error: o.kind === "refused" });
    }
  };

  // ---- focus ------------------------------------------------------------------------------------------------------------
  const pane = useRef<HTMLElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  // The analyst came back to the notebook (from the entry editor): the heading takes focus, once. A later mount (the tab
  // shown again) finds no request and leaves focus where it is.
  useEffect(() => {
    if (host.takeFocus()) heading.current?.focus();
  }, [host]);
  const openers = useRef(new Map<string, HTMLButtonElement>());
  const newButton = useRef<HTMLButtonElement>(null);
  const [wanted, setWanted] = useState<FocusWanted | null>(null);
  useEffect(() => {
    if (wanted === null || (wanted.after !== null && wanted.after === list)) return;
    const target = openers.current.get(wanted.key);
    if (target === undefined && wanted.after === null) return;
    setWanted(null);
    // Only while the analyst is still here: focus never jumps back from where they went meanwhile.
    const at = document.activeElement;
    if (target !== undefined && (at === null || at === document.body || pane.current?.contains(at))) target.focus();
  }, [wanted, list]);
  const focusAfterRead = (key: string) => setWanted({ key, after: list });

  // ---- a write, and what it says --------------------------------------------------------------------------------------
  /** Runs `work` for this case; its value, or the engine's refusal in words; null when it is no longer to be drawn. */
  const attempt = async <T,>(work: () => Promise<T>): Promise<{ value: T } | { refusal: string } | null> => {
    const holds = holder();
    try {
      const value = await work();
      return holds() ? { value } : null;
    } catch (e) {
      if (!holds() || isStale(e)) return null;
      return { refusal: messageOf(e) };
    }
  };
  const refuse = (text: string) => {
    setReport(null);
    setNote({ text, error: true });
  };

  // ---- opening and copying --------------------------------------------------------------------------------------------
  const open = (q: NotebookQuery) => {
    if (host.unsaved()) openSql?.({ text: q.sql, params: {}, run: false, fromNotebook: true });
    else host.load(q.sql);
  };
  const copy = async (q: NotebookQuery) => {
    const r = await attempt(() => notebookAdd(q.title, q.sql, q.description));
    if (r === null) return;
    if ("refusal" in r) return refuse(r.refusal);
    setReport(null);
    setNote({ text: `Copied “${q.title}” to this case.`, error: false });
    focusAfterRead(`case:${r.value}`);
  };

  // ---- rename (inline) and + new ---------------------------------------------------------------------------------------
  const [renaming, setRenaming] = useState<{ key: string; title: string; refusal: string | null; busy: boolean } | null>(null);
  const rename = async (q: NotebookQuery) => {
    if (renaming === null || renaming.busy || q.id === null) return;
    const title = renaming.title;
    setRenaming({ ...renaming, busy: true });
    const r = await attempt(() => notebookEdit(q.id!, title, null, null));
    if (r === null) return;
    if ("refusal" in r) return setRenaming((cur) => (cur === null ? null : { ...cur, refusal: r.refusal, busy: false }));
    setRenaming(null);
    focusAfterRead(q.key);
  };
  const stopRenaming = (key: string) => {
    setRenaming(null);
    setWanted({ key, after: null });
  };

  const [adding, setAdding] = useState<{ title: string; refusal: string | null; busy: boolean } | null>(null);
  const add = async () => {
    if (adding === null || adding.busy) return;
    const { title } = adding;
    const sql = host.text();
    setAdding({ ...adding, busy: true });
    const r = await attempt(() => notebookAdd(title, sql, ""));
    if (r === null) return;
    if ("refusal" in r) return setAdding((cur) => (cur === null ? null : { ...cur, refusal: r.refusal, busy: false }));
    host.saved(sql);
    setAdding(null);
    focusAfterRead(`case:${r.value}`);
  };

  // ---- move -----------------------------------------------------------------------------------------------------------
  const move = async (q: NotebookQuery, by: -1 | 1) => {
    const at = own.findIndex((x) => x.key === q.key);
    const to = at + by;
    if (q.id === null || at < 0 || to < 0 || to >= own.length) return;
    const r = await attempt(() => notebookMove(q.id!, to));
    if (r === null) return;
    if ("refusal" in r) return refuse(r.refusal);
    focusAfterRead(q.key);
  };
  const onQueryKey = (q: NotebookQuery) => (e: KeyboardEvent<HTMLButtonElement>) => {
    if (!e.altKey || e.ctrlKey || e.metaKey || (e.key !== "ArrowUp" && e.key !== "ArrowDown")) return;
    e.preventDefault();
    void move(q, e.key === "ArrowUp" ? -1 : 1);
  };

  // ---- edit and remove: each asks once --------------------------------------------------------------------------------
  const [asking, setAsking] = useState<Asking | null>(null);
  const [askRefusal, setAskRefusal] = useState<string | null>(null);
  const [askBusy, setAskBusy] = useState(false);
  /** After a remove, focus goes to the query beside it (else *+ new*); after Cancel, back to the button that asked. */
  const removed = useRef(false);
  const ask = (a: Asking) => {
    removed.current = false;
    setAskRefusal(null);
    setAskBusy(false);
    setAsking(a);
  };
  const confirm = async () => {
    if (asking === null || asking.query.id === null || askBusy) return;
    const id = asking.query.id!;
    setAskBusy(true);
    const r =
      asking.kind === "edit"
        ? await attempt(() => notebookEdit(id, null, asking.sql, null))
        : await attempt(() => notebookRemove(id));
    if (r === null) return;
    setAskBusy(false);
    if ("refusal" in r) return setAskRefusal(r.refusal);
    // An edit gives focus back to its *Edit*; a remove, to the query beside the one that went.
    if (asking.kind === "edit") host.saved(asking.sql);
    else removed.current = true;
    setAsking(null);
  };
  const afterAsk = () => {
    if (asking?.kind !== "remove" || !removed.current) return null;
    return (asking.neighbour === null ? undefined : openers.current.get(asking.neighbour)) ?? newButton.current;
  };

  // ---- export and import ------------------------------------------------------------------------------------------------
  const [fileBusy, setFileBusy] = useState(false);
  const viaFile = async (run: (holds: () => boolean) => Promise<FileOutcome | null>) => {
    setFileBusy(true);
    const holds = holder();
    try {
      const o = await run(holds);
      if (o !== null) show(o);
    } finally {
      if (mounted.current) setFileBusy(false);
    }
  };

  // ---- drawing --------------------------------------------------------------------------------------------------------
  const ref = (key: string) => (el: HTMLButtonElement | null) => {
    if (el) openers.current.set(key, el);
    else openers.current.delete(key);
  };
  const title = (q: NotebookQuery) => (
    <button
      ref={ref(q.key)}
      type="button"
      className="nb-open"
      title={q.description === "" ? undefined : displaySafeMultiline(q.description)}
      onClick={() => open(q)}
      onKeyDown={q.set === "case" ? onQueryKey(q) : undefined}
    >
      {displaySafe(q.title)}
    </button>
  );
  const params = (q: NotebookQuery) => (q.params.length === 0 ? null : <span className="nb-params">{paramsOf(q)}</span>);

  return (
    <section ref={pane} className="nb" aria-label="Notebook">
      {read?.error !== undefined && <p className="nb-error" role="alert">{displaySafe(messageOf(read.error))}</p>}
      {list === null && read?.error === undefined && <p className="nb-faint">Loading…</p>}

      <h3 ref={heading} className="nb-head" tabIndex={-1}>Triage starter · shipped with the app</h3>
      {list !== null && (
        <ul className="nb-list" aria-label="Triage starter">
          {starter.map((q) => (
            <li key={q.key} className="nb-item">
              <div className="nb-line">
                {title(q)}
                {params(q)}
              </div>
              <div className="nb-actions">
                <button type="button" className="link-button" aria-label={`Copy to this case: ${displaySafe(q.title)}`} onClick={() => void copy(q)}>
                  Copy to this case
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}

      <div className="nb-head nb-head-row">
        <h3 className="nb-head">This case</h3>
        <span className="nb-spacer" />
        <button ref={newButton} type="button" className="link-button" onClick={() => setAdding({ title: "", refusal: null, busy: false })}>
          + new
        </button>
        <button type="button" className="link-button" disabled={fileBusy} onClick={() => void viaFile((h) => exportNotebook(`${slot}:export`, h, reportError))}>
          Export…
        </button>
        <button type="button" className="link-button" disabled={fileBusy} onClick={() => void viaFile((h) => importNotebook(h, reportError))}>
          Import…
        </button>
      </div>
      {adding !== null && (
        <form
          className="nb-form"
          onSubmit={(e) => {
            e.preventDefault();
            void add();
          }}
        >
          <input
            type="text"
            aria-label="New query title"
            placeholder="Title for the editor's text"
            // *+ new* asked for this field: focus moves with the analyst
            autoFocus
            value={adding.title}
            onChange={(e) => setAdding({ ...adding, title: e.target.value, refusal: null })}
            onKeyDown={(e) => {
              if (e.key === "Escape") {
                e.preventDefault();
                setAdding(null);
                newButton.current?.focus();
              }
            }}
          />
          <button type="submit" disabled={adding.busy}>Save</button>
          {adding.refusal !== null && <p className="nb-error" role="alert">{displaySafe(adding.refusal)}</p>}
        </form>
      )}
      {list !== null && own.length === 0 && <p className="nb-faint">None yet: + new saves the editor's text here.</p>}
      {list !== null && own.length > 0 && (
        <ul className="nb-list" aria-label="This case">
          {own.map((q, i) => (
            <li key={q.key} className="nb-item" data-id={q.id ?? undefined}>
              {renaming?.key === q.key ? (
                <form
                  className="nb-form"
                  onSubmit={(e) => {
                    e.preventDefault();
                    void rename(q);
                  }}
                >
                  <input
                    type="text"
                    aria-label="Title"
                    // *Rename* asked for this field: focus moves with the analyst
                    autoFocus
                    value={renaming.title}
                    onChange={(e) => setRenaming({ ...renaming, title: e.target.value, refusal: null })}
                    onKeyDown={(e) => {
                      if (e.key === "Escape") {
                        e.preventDefault();
                        stopRenaming(q.key);
                      }
                    }}
                  />
                  {renaming.refusal !== null && <p className="nb-error" role="alert">{displaySafe(renaming.refusal)}</p>}
                </form>
              ) : (
                <div className="nb-line">
                  {title(q)}
                  {q.agent && (
                    <span className="nb-agent" title={addedBy({ agent_added: true, created_by: q.created_by ?? "" })}>
                      agent
                    </span>
                  )}
                  {params(q)}
                </div>
              )}
              <div className="nb-actions">
                <button type="button" className="link-button" aria-label={`Rename ${displaySafe(q.title)}`} onClick={() => setRenaming({ key: q.key, title: q.title, refusal: null, busy: false })}>
                  Rename
                </button>
                <button type="button" className="link-button" aria-label={`Edit ${displaySafe(q.title)}: save the editor's text over it`} onClick={() => ask({ kind: "edit", query: q, sql: host.text() })}>
                  Edit
                </button>
                <button type="button" className="link-button" aria-label={`Move ${displaySafe(q.title)} up`} title="Move up (Alt+↑)" disabled={i === 0} onClick={() => void move(q, -1)}>
                  ↑
                </button>
                <button type="button" className="link-button" aria-label={`Move ${displaySafe(q.title)} down`} title="Move down (Alt+↓)" disabled={i === own.length - 1} onClick={() => void move(q, 1)}>
                  ↓
                </button>
                <button
                  type="button"
                  className="link-button"
                  aria-label={`Remove ${displaySafe(q.title)}`}
                  onClick={() => ask({ kind: "remove", query: q, neighbour: (own[i + 1] ?? own[i - 1])?.key ?? null })}
                >
                  Remove
                </button>
              </div>
            </li>
          ))}
        </ul>
      )}

      {note !== null && (
        <p className={note.error ? "nb-note nb-error" : "nb-note"} role={note.error ? "alert" : "status"} aria-label={note.error ? "Notebook refusal" : "Notebook note"}>
          {displaySafe(note.text)}
        </p>
      )}
      {report !== null && (
        <div className="nb-note" role="status" aria-label="Import report">
          <p className="nb-report-head">{importSummary(report)}</p>
          {report.skipped.length > 0 && (
            <ul className="nb-skipped">
              {report.skipped.map((s) => (
                <li key={s.index}>{`query ${s.index + 1}: ${displaySafe(s.reason)}`}</li>
              ))}
            </ul>
          )}
        </div>
      )}

      {asking !== null && (
        <RecordDialog label={asking.kind === "edit" ? "Replace query" : "Remove query"} onClose={() => setAsking(null)} error={askRefusal} returnTo={afterAsk}>
          <p className="form-hint">
            {asking.kind === "edit"
              ? `Save the editor's text over “${displaySafe(asking.query.title)}”? Its SQL now is replaced; its title stays.`
              : `Remove “${displaySafe(asking.query.title)}” from this case's notebook?`}
          </p>
          <div className="form-buttons">
            <button type="button" disabled={askBusy} onClick={() => void confirm()}>
              {asking.kind === "edit" ? "Replace" : "Remove"}
            </button>
            <button type="button" onClick={() => setAsking(null)}>
              Cancel
            </button>
          </div>
        </RecordDialog>
      )}
    </section>
  );
}
