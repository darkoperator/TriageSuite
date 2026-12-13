// The SQL tab (screen 05): the schema on the left, the editor, the run bar and the result, and the notebook in the right
// pane (`Notebook.tsx`), which loads a query's text into this tab while its text is saved, else into a new SQL tab.
// A SQL tab opens from the top bar's *SQL* (empty), from *Open result as tab* (the text and values that were run, to run
// again with *Run*) and from anything else that hands `useShell().openSql` a text. It is not saved with the tabs; its text and
// placeholder values are its own while the window lives.
//
// Every query goes through the engine's one read-only path (`sql_run`: placeholders filled, then `query_sql_on`'s
// checks). The front end holds no SQL rule: the placeholders' names and the check's verdict are `sql_check`'s, asked
// 400 ms after the last keystroke; a refusal is shown under the editor in the engine's words, never in a dialog.
//
// What a run is at any moment (running its pages, out of date, stopped, done, refused) is one state machine,
// `lifecycle.ts`: this file sends it what happens and draws its state. A write to the case keeps what is drawn until
// the query asked again answers (step 3's F6); an answer to a run no longer current is never drawn.
//
// The result is read-only: no sort, no filter. When it keeps a relation's row id (`_ox_row`, `row_id_column`), S, U and
// M act on the selected rows' ids through step 3's rules, and the selection follows those ids across the re-read the
// write brings. Without it, the footer says marking needs `_ox_row`.
import { useCallback, useEffect, useMemo, useRef, useState, useSyncExternalStore, type KeyboardEvent, type ReactNode, type RefObject } from "react";
import { isCmdError, newQueryId, notebookAdd, queryCancel, schemaDescribe, sqlCheck, sqlExport } from "../api";
import type { SchemaListing } from "../contract/generated/SchemaListing";
import type { SchemaRelation } from "../contract/generated/SchemaRelation";
import type { SqlCheck } from "../contract/generated/SqlCheck";
import { pickCsvSavePath } from "../dialogs";
import Popover from "../grid/Popover";
import { anchorIdOf, emptySelection, fromPositions, indices, MAX_ACTION_ROWS, size, type Selection } from "../grid/selection";
import EntryEditor from "../records/EntryEditor";
import { isStale, messageOf, tooManyRows } from "../records/outcomes";
import { useCaseRead } from "../records/useCaseRead";
import { useRowActions, type RowSource } from "../records/useRowActions";
import { useShell } from "../shell/context";
import type { Tab } from "../shell/tabs";
import { displaySafe } from "../text";
import Editor, { type EditorHandle } from "./Editor";
import { drawnIsCurrent, drawnOf, heldOf, runOf, type Run } from "./lifecycle";
import Notebook, { type NotebookHost } from "./Notebook";
import ResultGrid from "./ResultGrid";
import { SqlRunner } from "./runner";
import Schema from "./Schema";
import "./sql.css";

const fmt = (n: number) => n.toLocaleString("en-US");
const plural = (n: number, one: string, many: string) => `${fmt(n)} ${n === 1 ? one : many}`;
/** The row limits the run bar offers; each is read in pages of at most `MAX_LIMIT`. */
const LIMITS = [100, 1000, 10_000] as const;
const DEFAULT_LIMIT = 1000;
/** How long the check waits after the last keystroke. */
const CHECK_DELAY_MS = 400;
/** Why X, S, U and M do nothing on a result without a row id. */
const NO_ROW_ID = "marking needs _ox_row in the result";
/** Why the row actions and the export are off while the rows drawn are from before a change of the case. */
const STALE_ROWS = "the case changed: wait for the query to answer again";
/** The keys of the row actions a SQL result takes: the marks and M. */
const MARK_KEYS = new Set(["x", "s", "u", "m"]);
const NO_RELATIONS: readonly SchemaRelation[] = [];

/** The selection, and the run it is of: a selection's indexes mean something only in its run's rows. */
interface Picked {
  of: Run | null;
  sel: Selection;
}

/**
 * The selection for `drawn`, from what was picked in another run's rows: the same rows by their ids when `drawn` is the
 * same request read again (a write's re-read) and the ids were resolved, else nothing.
 */
function carried(picked: Picked, drawn: Run | null): Picked {
  const { of, sel } = picked;
  if (drawn === null || of === null || of.request !== drawn.request || sel.ids === null || drawn.rowIdColumn === null) {
    return { of: drawn, sel: emptySelection };
  }
  const col = drawn.rowIdColumn;
  const at = new Map<number, number>();
  drawn.rows.forEach((r, i) => {
    const id = r[col];
    if (id !== null && id !== undefined && !at.has(Number(id))) at.set(Number(id), i);
  });
  const wanted = sel.anchorId === null || sel.ids.includes(sel.anchorId) ? sel.ids : [...sel.ids, sel.anchorId];
  const positions = wanted.map((id): [number, number | null] => [id, at.get(id) ?? null]);
  return { of: drawn, sel: fromPositions(positions, sel.ids, sel.anchorId) };
}

export default function SqlTab({ tab, active }: { tab: Tab; active: boolean }): ReactNode {
  const { change, settings, reportError, reportNote, openSql, setRightPane, exportJob, exportRunning, beginExport, endExport, caseEpoch } = useShell();
  const slot = `tab:${tab.id}:sql`;
  const opening = tab.sql ?? { text: "", params: {}, run: false };

  // ---- the text, its check and its placeholders ---------------------------------------------------------------------
  const editor = useRef<EditorHandle>(null);
  const [text, setText] = useState(opening.text);
  const [values, setValues] = useState<Record<string, string>>(opening.params);
  const [limit, setLimit] = useState<number>(DEFAULT_LIMIT);
  const [check, setCheck] = useState<{ text: string; result: SqlCheck } | null>(null);
  /** Rises with each notebook load, so the same text loaded again is checked again (its boxes come back). */
  const [checkSeq, setCheckSeq] = useState(0);
  // The check of the text 400 ms after the last change: one at a time, the one in flight cancelled by the next keystroke,
  // and an answer kept only for the text it was asked about. An empty text has nothing to check.
  useEffect(() => {
    if (!active || text === "") return;
    let live = true;
    let asked: string | null = null;
    let settled = false;
    const timer = setTimeout(() => {
      asked = newQueryId();
      sqlCheck(text, `${slot}:check`, asked).then(
        (result) => {
          settled = true;
          if (live) setCheck({ text, result });
        },
        (e: unknown) => {
          settled = true;
          if (live && !isStale(e)) reportError(e);
        },
      );
    }, CHECK_DELAY_MS);
    return () => {
      live = false;
      clearTimeout(timer);
      if (asked !== null && !settled) {
        void queryCancel([asked]).catch((e: unknown) => {
          if (!isStale(e)) reportError(e);
        });
      }
    };
  }, [text, active, slot, reportError, checkSeq]);
  /** The check of the text shown now; null while it is being asked. */
  const shownCheck = check !== null && check.text === text ? check.result : null;
  /** The boxes: the names the last check gave, kept while the next is asked so they do not blink as the analyst types. */
  const names = check?.result.params ?? [];
  const error = useMemo(
    () => (check !== null && !check.result.ok && check.result.position !== null ? { at: check.result.position, text: check.text } : null),
    [check],
  );

  // ---- the run --------------------------------------------------------------------------------------------------------
  // The run's whole life is the machine's (`lifecycle.ts`); the runner holds its state and makes its backend calls.
  const [runner] = useState(() => new SqlRunner(slot));
  const life = useSyncExternalStore(runner.subscribe, runner.current);
  useEffect(() => {
    runner.setErrorHandler(reportError);
  }, [runner, reportError]);
  useEffect(() => () => runner.send({ type: "leave" }), [runner]);
  const latest = useRef({ text, values, limit });
  useEffect(() => {
    latest.current = { text, values, limit };
  });
  // The notebook's seam (ruling R-16b): only the text this tab last loaded from the notebook (or opened with from it) or
  // saved to it is saved; anything else in the editor (typed, or the text the tab opened with from a stack or a result)
  // is the analyst's, which a query opened from the notebook never replaces.
  const savedText = useRef(opening.fromNotebook === true ? opening.text : "");
  /** Set by *Back to the notebook*; the notebook's next mount takes it, once. */
  const notebookFocus = useRef(false);
  const [host] = useState<NotebookHost>(() => ({
    text: () => latest.current.text,
    unsaved: () => latest.current.text !== "" && latest.current.text !== savedText.current,
    // A loaded query starts clean: no placeholder value and no run of the text it replaced.
    load: (sql) => {
      savedText.current = sql;
      latest.current = { ...latest.current, text: sql, values: {} };
      setValues({});
      setCheck(null);
      setCheckSeq((n) => n + 1);
      runner.send({ type: "clear" });
      editor.current?.replace(sql);
    },
    saved: (sql) => {
      savedText.current = sql;
    },
    takeFocus: () => {
      const asked = notebookFocus.current;
      notebookFocus.current = false;
      return asked;
    },
  }));
  const run = useCallback(() => {
    const { text: sql, values: params, limit: rows } = latest.current;
    runner.send({ type: "start", id: newQueryId(), request: { sql, params, limit: rows } });
  }, [runner]);
  // A tab opened with `run` set runs its text once, as it opens.
  const runAtOpen = useRef(opening.run);
  useEffect(() => {
    if (!runAtOpen.current) return;
    runAtOpen.current = false;
    run();
  }, [run]);
  // Every write to the case can move a query's answer (a query may read the case's own tables): it is asked again at
  // once when the tab is shown, else when it is next shown.
  const shown = useRef(active);
  useEffect(() => {
    shown.current = active;
  });
  const seenGeneration = useRef(change.generation);
  useEffect(() => {
    if (seenGeneration.current === change.generation) return;
    seenGeneration.current = change.generation;
    runner.send({ type: "case-changed", id: newQueryId(), shown: shown.current });
  }, [change.generation, runner]);
  useEffect(() => {
    if (active) runner.send({ type: "shown", id: newQueryId() });
  }, [active, runner]);
  const cancel = () => runner.send({ type: "cancel" });

  // Focus moves with the analyst: into the editor each time the tab is shown (after the editor has mounted, so a
  // remounted editor gets it too).
  useEffect(() => {
    if (active) editor.current?.focus();
  }, [active]);

  // ---- the schema -----------------------------------------------------------------------------------------------------
  const schema = useCaseRead<SchemaListing>(active ? "schema" : null, change.generation, (next) => schemaDescribe(`${slot}:schema`, next()), reportError);
  const relations = schema?.value?.items ?? NO_RELATIONS;

  // ---- what is drawn, and the selection in it ---------------------------------------------------------------------------
  const current = runOf(life);
  const held = heldOf(life);
  const drawn = drawnOf(life);
  const [picked, setPicked] = useState<Picked>({ of: null, sel: emptySelection });
  // A new run's rows: the selection is carried by row id when it is the same query read again, else dropped. Pages of
  // the same run add rows after the selected ones, which keep their places.
  let selection = picked.sel;
  if ((picked.of?.id ?? null) !== (drawn?.id ?? null)) {
    const next = carried(picked, drawn);
    setPicked(next);
    selection = next.sel;
  }
  const drawnRef = useRef(drawn);
  const selRef = useRef(selection);
  useEffect(() => {
    drawnRef.current = drawn;
    selRef.current = selection;
  });

  // X, S, U and M on the selected rows' ids (`_ox_row`), resolved before the write so the re-read keeps them selected. While
  // the rows drawn are from before a change of the case they are refused: the ids may name rows that moved (final
  // review I2).
  const rowSource: RowSource = {
    rows: async () => {
      const d = drawnRef.current;
      const s = selRef.current;
      if (d === null || size(s) === 0) return null;
      if (!drawnIsCurrent(runner.current())) return { refused: STALE_ROWS };
      if (d.rowIdColumn === null) return { refused: NO_ROW_ID };
      if (size(s) > MAX_ACTION_ROWS) return { refused: tooManyRows(size(s)) };
      const col = d.rowIdColumn;
      const ids: number[] = [];
      for (const i of indices(s)) {
        const id = d.rows[i]?.[col];
        if (id !== null && id !== undefined) ids.push(Number(id));
      }
      setPicked({ of: d, sel: { ...s, ids, anchorId: anchorIdOf(s, ids) } });
      return ids;
    },
    noteRow: () => null,
  };
  const [entry, setEntry] = useState<number | null>(null);
  const actions = useRowActions(rowSource, { report: reportError, note: reportNote, onEntry: setEntry, enabled: active });
  const entryNode = useMemo(
    () =>
      entry === null ? null : (
        <EntryEditor
          key={entry}
          entryId={entry}
          slot={`tab:${tab.id}:entry`}
          candidates
          backLabel="Back to the notebook"
          onBack={() => {
            notebookFocus.current = true;
            setEntry(null);
          }}
        />
      ),
    [entry, tab.id],
  );
  const notebookNode = useMemo(() => <Notebook host={host} slot={`tab:${tab.id}:notebook`} />, [host, tab.id]);
  // The right pane: the entry M made, while there is one, else the notebook, each under its own title.
  const paneNode = entryNode ?? notebookNode;
  const paneTitle = entryNode !== null ? "Timeline entry" : "Notebook";
  useEffect(() => {
    if (!active) return;
    setRightPane(paneNode, paneTitle);
    return () => setRightPane(null);
  }, [active, paneNode, paneTitle, setRightPane]);
  const onResultKey = (e: KeyboardEvent): boolean => (MARK_KEYS.has(e.key.toLowerCase()) ? actions.onKey(e) : false);

  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  // ---- the run bar's other actions -----------------------------------------------------------------------------------
  /** A line beside the run bar: an export's or a save's outcome. Neutral, or the engine's refusal. */
  const [note, setNote] = useState<{ text: string; error: boolean } | null>(null);
  /** What is drawn is the case's as it is now: the export (which runs the query again) writes what is shown. */
  const fresh = drawnIsCurrent(life);
  const runnable = drawn !== null && drawn.error === null && fresh;

  /** Every row of the query that was run, with its values (ruling R-11b), to a CSV file: a job the status bar cancels. */
  const exportCsv = async () => {
    const d = drawnRef.current;
    if (d === null || !drawnIsCurrent(runner.current())) return;
    const refuse = () => setNote({ text: "An export is running.", error: true });
    if (exportRunning?.()) return refuse();
    // The export belongs to the case and the tab it was asked in: once either is gone (the case closed or another
    // entered while the save dialog was up, the tab closed), the query is not run against what replaced it, and its
    // ending is not drawn.
    const epoch = caseEpoch?.() ?? 0;
    const holds = () => mounted.current && (caseEpoch?.() ?? 0) === epoch;
    let path: string | null;
    try {
      path = await pickCsvSavePath();
    } catch (e) {
      if (holds()) reportError(e);
      return;
    }
    if (path === null || !holds()) return;
    // The case changed while the save dialog was up: the rows shown are no longer what the export would write.
    if (!drawnIsCurrent(runner.current())) return setNote({ text: STALE_ROWS, error: true });
    const queryId = newQueryId();
    if (beginExport && !beginExport({ queryId, zoneTimes: false })) return refuse();
    setNote(null);
    try {
      const report = await sqlExport(d.request.sql, d.request.params, path, `${slot}:export`, queryId);
      if (holds()) setNote({ text: `Exported ${plural(report.rows, "row", "rows")} to ${report.path}.`, error: false });
    } catch (e) {
      if (!holds()) return;
      if (isCmdError(e) && e.code === "interrupted") setNote({ text: "Export cancelled.", error: false });
      else if (!isStale(e)) setNote({ text: messageOf(e), error: true });
    } finally {
      endExport?.(queryId); // frees the slot only while it is this job's
    }
  };

  const [saveOpen, setSaveOpen] = useState(false);
  const saveButton = useRef<HTMLButtonElement>(null);
  const closeSave = useCallback(() => setSaveOpen(false), [setSaveOpen]);

  const openResult = () => {
    if (drawn === null) return;
    openSql?.({ text: drawn.request.sql, params: drawn.request.params, run: false });
  };

  // ---- drawing --------------------------------------------------------------------------------------------------------
  const running = life.phase === "running";
  const refreshing = (running || life.phase === "outdated") && held !== null;
  let status: ReactNode = null;
  if (refreshing) {
    status = (
      <>
        {"the case changed: running again…"}
        {running && (
          <>
            {" · "}
            <button type="button" className="link-button" onClick={cancel}>Cancel</button>
          </>
        )}
      </>
    );
  } else if (running && current !== null) {
    status = (
      <>
        {current.pages === 0 ? "running…" : `${plural(current.rows.length, "row", "rows")} so far…`}
        {" · "}
        <button type="button" className="link-button" onClick={cancel}>Cancel</button>
      </>
    );
  } else if (life.phase === "refused") {
    status = "refused";
  } else if (life.phase === "stopped" && current !== null) {
    status = held !== null
      ? "the case changed: running again was stopped · the rows are from before the change"
      : `stopped after ${plural(current.rows.length, "row", "rows")}${life.stale ? " · the case changed since: the rows are from before the change" : ""}`;
  } else if (life.phase === "done") {
    const secs = ((current!.ms ?? 0) / 1000).toFixed(2);
    status = `${plural(current!.rows.length, "row", "rows")} · ${secs} s · read-only connection${current!.truncated ? " · more rows past the limit" : ""}`;
  }

  const showGrid = drawn !== null && drawn.pages > 0;
  const fontSize = settings.font_size;

  return (
    <div className="sql">
      <Schema listing={schema?.value ?? null} error={schema?.error !== undefined ? messageOf(schema.error) : null} onInsert={(t) => editor.current?.insert(t)} />
      <div className="sql-main">
        <div className="sql-editor-pane">
          <Editor ref={editor} initial={opening.text} label="SQL" schema={relations} error={error} onChange={setText} onRun={run} />
          <p className="sql-check" role="status" aria-label="Check">
            {shownCheck !== null && !shownCheck.ok && shownCheck.message !== null ? displaySafe(shownCheck.message) : ""}
          </p>
          {drawn?.error != null && (
            <p className="sql-refusal" role="alert" aria-label="Run refusal">{displaySafe(drawn.error)}</p>
          )}
        </div>

        <div className="sql-runbar">
          <button type="button" className="sql-run" aria-label="Run" onClick={run}>Run · Ctrl+Enter</button>
          {names.map((name) => (
            <label key={name} className="sql-param">
              <span className="sql-param-name">{`[${displaySafe(name)}]`}</span>
              <input
                type="text"
                aria-label={`[${displaySafe(name)}]`}
                spellCheck={false}
                value={values[name] ?? ""}
                onChange={(e) => {
                  const v = e.target.value;
                  setValues((cur) => ({ ...cur, [name]: v }));
                }}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
                    e.preventDefault();
                    run();
                  }
                }}
              />
            </label>
          ))}
          <select aria-label="Limit" className="sql-limit" value={limit} onChange={(e) => setLimit(Number(e.target.value))}>
            {LIMITS.map((n) => <option key={n} value={n}>{`limit ${fmt(n)}`}</option>)}
          </select>
          <span className={life.phase === "refused" ? "sql-status sql-status-refused" : "sql-status"} role="status" aria-label="Run status">
            {status}
          </span>
          <span className="sql-spacer" />
          <span className="sql-pop">
            <button ref={saveButton} type="button" className="link-button" aria-expanded={saveOpen} disabled={text === ""} onClick={() => setSaveOpen((o) => !o)}>
              Save to notebook
            </button>
            {saveOpen && <SaveToNotebook anchor={saveButton} sql={text} onClose={closeSave} onSaved={(t) => {
              host.saved(text);
              setNote({ text: t, error: false });
            }} />}
          </span>
          <button type="button" className="link-button" disabled={drawn === null} onClick={openResult}>Open result as tab</button>
          <button
            type="button"
            className="link-button"
            disabled={!runnable || exportJob != null}
            title={fresh ? undefined : STALE_ROWS}
            onClick={() => void exportCsv()}
          >
            Export CSV
          </button>
        </div>
        {note !== null && (
          <p className={note.error ? "sql-note-line sql-error" : "sql-note-line"} role={note.error ? "alert" : "status"}>{displaySafe(note.text)}</p>
        )}

        <div className="sql-result">
          {showGrid ? (
            <ResultGrid
              columns={drawn.columns}
              timeSemantics={drawn.timeSemantics}
              rows={drawn.rows}
              fontSize={fontSize}
              selection={selection}
              onSelect={(sel) => setPicked({ of: drawn, sel })}
              onKey={onResultKey}
            />
          ) : (
            <p className="sql-faint sql-pad">
              {drawn === null ? "Write one SELECT and press Ctrl+Enter. Only reading is possible: no file, no network, no change to the case." : ""}
            </p>
          )}
        </div>
        <div className="sql-footer">
          <span role="status" aria-label="Result footer">
            {showGrid && (
              <>
                {`${plural(drawn.rows.length, "row", "rows")} · read-only: sort and filter are not offered on a SQL result · `}
                {drawn.rowIdColumn === null ? (
                  <>marking needs <code>_ox_row</code> in the result</>
                ) : (
                  <>X, S, U and M act on the rows&apos; <code>_ox_row</code></>
                )}
                {drawn.clipped && " · some cells were cut at the engine's cap; Export CSV writes them whole"}
                {" · times are shown as typed: an instant in UTC (Z), a TIMESTAMP as written, zone unknown (?tz)"}
              </>
            )}
          </span>
          <span className="sql-faint">SELECT only · no file or network access from SQL</span>
        </div>
      </div>
      {actions.dialog}
    </div>
  );
}

/** *Save to notebook*: the text as a new query of the case's notebook, under a title the engine checks. */
function SaveToNotebook({
  anchor, sql, onClose, onSaved,
}: {
  anchor: RefObject<HTMLButtonElement | null>;
  sql: string;
  onClose(): void;
  onSaved(note: string): void;
}): ReactNode {
  const [title, setTitle] = useState("");
  const [refusal, setRefusal] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const save = async () => {
    setSaving(true);
    try {
      await notebookAdd(title, sql, "");
      onSaved(`Saved to the notebook as “${title}”.`);
      onClose();
    } catch (e) {
      setRefusal(messageOf(e));
    } finally {
      setSaving(false);
    }
  };
  return (
    <Popover label="Save to notebook" anchor={anchor} onClose={onClose} className="sql-popover">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void save();
        }}
      >
        <label className="sql-field">
          Title
          <input type="text" value={title} onChange={(e) => setTitle(e.target.value)} />
        </label>
        {refusal !== null && <p role="alert" className="sql-error">{displaySafe(refusal)}</p>}
        <button type="submit" disabled={saving}>Save</button>
      </form>
    </Popover>
  );
}
