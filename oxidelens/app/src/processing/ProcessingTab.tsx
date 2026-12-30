// The Processing tab (step 6), pinned after Review: the open case's processing queue. Captures are added with the
// folder or archive picker, or dropped on the tab; the backend validates each one with `TriageSuite validate` as it is
// added. *Run queue* runs the queued items one at a time, each into its own fresh folder under the case's output folder;
// the selected item shows its per-host and per-tool progress and its log, and can be cancelled or retried (a partial
// run also offers *Retry failed tools*, ruling P11). Exit 0 and 5 load the run into the case (5 labelled partial with its
// failed tools); any other exit or a cancel loads nothing and leaves the output on disk. That is the backend's work:
// this screen only draws the queue (`QueueView`) and sends what the analyst asks.
//
// The queue is re-read on every `processing-changed` while the tab is shown, and when it is shown again; only the
// latest read is drawn. Item times are typed on the case's display-zone clock and sent as typed (the backend converts
// them). An agent cannot start, cancel or configure processing: there is no agent path to any of this.
import { useCallback, useEffect, useRef, useState, type MouseEvent } from "react";
import {
  isCmdError, onPathsDropped, onProcessingChanged, processingAdd, processingCancel, processingOpen, processingRemove, processingRetry,
  processingRunQueue, processingSetOptions, processingSetOutput, processingState,
} from "../api";
import type { ItemOptions } from "../contract/generated/ItemOptions";
import type { ItemState } from "../contract/generated/ItemState";
import type { ItemView } from "../contract/generated/ItemView";
import type { QueueView } from "../contract/generated/QueueView";
import { pickCaptureFolders, pickCaptureZips, pickOutputFolder } from "../dialogs";
import { useShell } from "../shell/context";
import type { TabBodyProps } from "../shell/slots";
import { displaySafe } from "../text";
import LogView from "./LogView";
import Progress from "./Progress";
import { useEffectiveBinary } from "./useEffectiveBinary";
import "./processing.css";

/** The time range's hint, word for word (the Global Constraints' copy). */
export const RANGE_HINT = "filters event logs, IIS logs and the USN journal only; overrides the TOML's timeline bounds";

type Kind = ItemState["kind"];

const LABEL: Record<Kind, string> = {
  validating: "Validating…", invalid: "Invalid", queued: "Queued", preflight: "Checking…", blocked: "Blocked", running: "Running",
  importing: "Importing", done: "Done", partial: "Partial", failed: "Failed", cancelled: "Cancelled",
};
/** The colour each state is drawn in: a fixed class per state. */
const TONE: Record<Kind, string> = {
  validating: "proc-tone-running", invalid: "proc-tone-bad", queued: "proc-tone-muted", preflight: "proc-tone-running",
  blocked: "proc-tone-bad", running: "proc-tone-running", importing: "proc-tone-running", done: "proc-tone-ok", partial: "proc-tone-warn",
  failed: "proc-tone-bad", cancelled: "proc-tone-muted",
};
/** Being worked on: its options are fixed and it cannot be removed. */
const BUSY: ReadonlySet<Kind> = new Set(["preflight", "running", "importing"]);
const CANCELLABLE: ReadonlySet<Kind> = new Set(["queued", "preflight", "running"]);
const RETRYABLE: ReadonlySet<Kind> = new Set(["blocked", "failed", "partial", "cancelled"]);

const messageOf = (e: unknown) => (isCmdError(e) ? e.message : e instanceof Error ? e.message : String(e));
/** A read that lost to a newer one, or to the case closing, is not an error to show. */
const isQuiet = (e: unknown) => isCmdError(e) && (e.code === "superseded" || e.code === "interrupted" || e.code === "no_case");

/** `text` ended as a sentence: a period added unless it already ends in one (or another stop). */
const sentence = (text: string): string => ([".", "!", "?"].some((stop) => text.endsWith(stop)) ? text : `${text}.`);

function stateLine(item: ItemView): string {
  const s = item.state;
  switch (s.kind) {
    case "validating": return "TriageSuite is validating the capture…";
    case "invalid": return `Not a capture TriageSuite can run: ${s.reason}`;
    case "queued": return "Queued: it runs when the queue reaches it.";
    case "preflight": return "Checking the suite, the config, the time range and the output folder…";
    case "blocked": return "Preflight found reasons not to run:";
    case "running": return "Running.";
    case "importing": return "Adding the run to the case…";
    case "done":
      return s.failed.length > 0 ? `Loaded into the case; these tools failed: ${s.failed.join(", ")}.` : "Loaded into the case.";
    case "partial":
      return s.failed.length > 0
        ? `Loaded into the case, partial: these tools failed: ${s.failed.join(", ")}.`
        : "Loaded into the case, partial: damaged files were read only in part. A retry reads no more. See Needs attention in the Overview.";
    case "failed": return `${sentence(s.message)} Nothing was loaded; the output stays on disk.`;
    case "cancelled": return "Cancelled: nothing was loaded; the output stays on disk.";
  }
}

/** An item's line in the queue: its state, and for a partial run, or a done one with a failed external tool, the
 *  tools that failed. */
function itemLabel(item: ItemView): string {
  const s = item.state;
  // No tool failed: files that lost data, which the tools read in part.
  if (s.kind === "partial" && s.failed.length === 0) return "Partial · damaged files";
  if (s.kind === "partial") return `Partial · ${s.failed.join(", ")} failed`;
  if (s.kind === "done" && s.failed.length > 0) return `Done · ${s.failed.join(", ")} failed`;
  return LABEL[s.kind];
}

// ---- the options ------------------------------------------------------------------------------------------------------

interface Draft {
  profile: string;
  start: string;
  end: string;
  only: string;
  skip: string;
  skip_hashes: boolean;
  jobs: string;
  heavy_jobs: string;
}

const draftOf = (o: ItemOptions): Draft => ({
  profile: o.profile ?? "", start: o.start ?? "", end: o.end ?? "", only: o.only.join(" "), skip: o.skip.join(" "),
  skip_hashes: o.skip_hashes, jobs: o.jobs === null ? "" : String(o.jobs), heavy_jobs: o.heavy_jobs === null ? "" : String(o.heavy_jobs),
});

/** Empty is no value; the backend trims and checks the rest. */
const text = (s: string): string | null => (s === "" ? null : s);
/** The tool keys typed, one per word. */
const keys = (s: string): string[] => s.split(/[\s,]+/).filter((k) => k !== "");
/** A count as typed: empty is none, a whole number is sent for the backend to check, anything else is `undefined`. */
const count = (s: string): number | null | undefined => {
  if (s.trim() === "") return null;
  const n = Number(s);
  return Number.isSafeInteger(n) ? n : undefined;
};

/** Whether two drafts hold the same text. */
const sameDraft = (a: Draft, b: Draft) => (Object.keys(a) as (keyof Draft)[]).every((k) => a[k] === b[k]);

function OptionsForm({ item, zone, disabled, onSave, onDirty }: {
  item: ItemView; zone: string; disabled: boolean; onSave(o: ItemOptions): void;
  /** Told whether the form holds typed options that are not saved: a run would not use them. */
  onDirty(dirty: boolean): void;
}) {
  const [d, setD] = useState<Draft>(() => draftOf(item.options));
  // The saved options, as the backend checked them: the form shows them again once they change (after a save).
  const saved = JSON.stringify(item.options);
  const [shown, setShown] = useState(saved);
  if (shown !== saved) {
    setShown(saved);
    setD(draftOf(item.options));
  }
  const dirty = !disabled && !sameDraft(d, draftOf(item.options));
  useEffect(() => {
    onDirty(dirty);
  }, [dirty, onDirty]);
  useEffect(() => () => onDirty(false), [onDirty]);
  const [notNumber, setNotNumber] = useState(false);
  const set = (patch: Partial<Draft>) => setD((prev) => ({ ...prev, ...patch }));
  const id = (field: string) => `proc-${item.id}-${field}`;
  const hint = id("range-hint");
  const save = () => {
    const jobs = count(d.jobs);
    const heavy = count(d.heavy_jobs);
    // The field holds text; the contract takes a number. Which numbers are allowed is the backend's to say.
    setNotNumber(jobs === undefined || heavy === undefined);
    if (jobs === undefined || heavy === undefined) return;
    onSave({
      profile: text(d.profile), start: text(d.start), end: text(d.end), only: keys(d.only), skip: keys(d.skip), skip_hashes: d.skip_hashes,
      jobs, heavy_jobs: heavy,
    });
  };
  return (
    <form
      className="proc-options"
      aria-label="Run options"
      onSubmit={(e) => {
        e.preventDefault();
        if (!disabled) save();
      }}
    >
      <fieldset className="proc-fields" disabled={disabled}>
        <legend>{`Time range (${displaySafe(zone)})`}</legend>
        <label htmlFor={id("start")}>Start</label>
        <input id={id("start")} type="text" placeholder="YYYY-MM-DD HH:MM:SS" aria-describedby={hint} value={d.start} onChange={(e) => set({ start: e.target.value })} />
        <label htmlFor={id("end")}>End</label>
        <input id={id("end")} type="text" placeholder="YYYY-MM-DD HH:MM:SS" aria-describedby={hint} value={d.end} onChange={(e) => set({ end: e.target.value })} />
        <p id={hint} className="proc-hint">{RANGE_HINT}</p>
      </fieldset>
      <fieldset className="proc-fields" disabled={disabled}>
        <legend>Run</legend>
        <label htmlFor={id("profile")}>Profile</label>
        <input id={id("profile")} type="text" value={d.profile} onChange={(e) => set({ profile: e.target.value })} />
        <label htmlFor={id("only")}>Only tools</label>
        <input id={id("only")} type="text" placeholder="evtx srum" value={d.only} onChange={(e) => set({ only: e.target.value })} />
        <label htmlFor={id("skip")}>Skip tools</label>
        <input id={id("skip")} type="text" value={d.skip} onChange={(e) => set({ skip: e.target.value })} />
        <label htmlFor={id("jobs")}>Jobs</label>
        <input id={id("jobs")} type="text" inputMode="numeric" value={d.jobs} onChange={(e) => set({ jobs: e.target.value })} />
        <label htmlFor={id("heavy")}>Heavy jobs</label>
        <input id={id("heavy")} type="text" inputMode="numeric" value={d.heavy_jobs} onChange={(e) => set({ heavy_jobs: e.target.value })} />
        <label className="proc-check">
          <input type="checkbox" checked={d.skip_hashes} onChange={(e) => set({ skip_hashes: e.target.checked })} />
          Skip hashes
        </label>
      </fieldset>
      <div className="proc-buttons">
        <button type="submit" disabled={disabled}>Save options</button>
        {dirty && (
          <>
            <span className="proc-error" role="status">Unsaved options: a run uses the saved ones.</span>
            <button type="button" onClick={() => setD(draftOf(item.options))}>Discard changes</button>
          </>
        )}
        {disabled && <span className="proc-muted">The options are fixed while the item is processed.</span>}
        {notNumber && <span className="proc-error" role="alert">Jobs and heavy jobs are whole numbers.</span>}
      </div>
    </form>
  );
}

// ---- the selected item ------------------------------------------------------------------------------------------------

interface Actions {
  cancel(id: number): void;
  retry(id: number, failedOnly: boolean): void;
  remove(id: number): void;
  openLogs(id: number): void;
  saveOptions(id: number, o: ItemOptions): void;
}

function ItemDetail({ item, zone, active, act, unsaved, onDirty }: {
  item: ItemView; zone: string; active: boolean; act: Actions; unsaved: boolean; onDirty(dirty: boolean): void;
}) {
  const kind = item.state.kind;
  const dirLabel = `proc-${item.id}-dir`;
  const form = (
    <OptionsForm key={`options-${item.id}`} item={item} zone={zone} disabled={BUSY.has(kind) || kind === "validating"} onSave={(o) => act.saveOptions(item.id, o)} onDirty={onDirty} />
  );
  const progress = <Progress key="progress" progress={item.progress} />;
  const log = <LogView key="log" id={item.id} running={kind === "running"} hasDir={item.item_dir !== null} active={active} />;
  return (
    <section className="proc-detail" aria-label="Selected capture">
      <h3 className="proc-detail-title">{displaySafe(item.name)}</h3>
      <p className="proc-path"><span className="proc-muted">Capture: </span><code>{displaySafe(item.capture)}</code></p>
      {item.item_dir !== null && (
        <p className="proc-path">
          <span id={dirLabel} className="proc-muted">Output folder of this run</span>
          {": "}
          <code aria-labelledby={dirLabel}>{displaySafe(item.item_dir)}</code>
        </p>
      )}
      <p className={`proc-state ${TONE[kind]}`}>{displaySafe(stateLine(item))}</p>
      {item.state.kind === "blocked" && (
        <ul className="proc-findings" aria-label="Preflight findings">
          {item.state.findings.map((f, ix) => <li key={ix}>{displaySafe(f)}</li>)}
        </ul>
      )}
      {item.notes.length > 0 && (
        <ul className="proc-notes" aria-label="Notes">
          {item.notes.map((n, ix) => <li key={ix}>{displaySafe(n)}</li>)}
        </ul>
      )}
      {item.warnings.length > 0 && (
        <ul className="proc-warnings" aria-label="Warnings">
          {item.warnings.map((w, ix) => <li key={ix}>{displaySafe(w)}</li>)}
        </ul>
      )}
      <div className="proc-buttons">
        {CANCELLABLE.has(kind) && <button type="button" onClick={() => act.cancel(item.id)}>Cancel</button>}
        {RETRYABLE.has(kind) && <button type="button" disabled={unsaved} onClick={() => act.retry(item.id, false)}>Retry</button>}
        {item.state.kind === "partial" && item.state.failed.length > 0 && <button type="button" disabled={unsaved} onClick={() => act.retry(item.id, true)}>Retry failed tools</button>}
        {!BUSY.has(kind) && <button type="button" onClick={() => act.remove(item.id)}>Remove</button>}
        {item.item_dir !== null && <button type="button" onClick={() => act.openLogs(item.id)}>Open process logs</button>}
      </div>
      {
        // While the item is worked on, what it is doing comes first and the (fixed) options after; otherwise the
        // options do. Keyed, so the log keeps its text and its polling when the order flips.
        (BUSY.has(kind) ? [progress, log, form] : [form, progress, log])
      }
    </section>
  );
}

// ---- the tab ----------------------------------------------------------------------------------------------------------

export default function ProcessingTab({ active }: TabBodyProps) {
  const { summary, settings, openSettings } = useShell();
  const [queue, setQueue] = useState<QueueView | null>(null);
  const [selected, setSelected] = useState<number | null>(null);
  // The selected item's options form holds typed options that are not saved.
  const [unsaved, setUnsaved] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Every read and every answer that carries the queue takes a number; only the latest one's queue is drawn.
  const seq = useRef(0);
  const activeRef = useRef(active);
  useEffect(() => {
    activeRef.current = active;
  });

  const report = useCallback((e: unknown) => {
    if (!isQuiet(e)) setError(messageOf(e));
  }, []);

  const refresh = useCallback(() => {
    const mine = ++seq.current;
    processingState().then(
      (q) => mine === seq.current && setQueue(q),
      (e) => mine === seq.current && report(e),
    );
  }, [report]);

  /** Runs a command that answers the queue, and draws it unless a newer read went out meanwhile. */
  const withQueue = useCallback(
    async (send: () => Promise<QueueView>) => {
      setError(null);
      const mine = ++seq.current;
      try {
        const q = await send();
        if (mine === seq.current) setQueue(q);
      } catch (e) {
        report(e);
      }
    },
    [report],
  );

  /** Runs a command that answers nothing: the `processing-changed` it causes re-reads the queue. */
  const send = useCallback(
    async (command: () => Promise<unknown>) => {
      setError(null);
      try {
        await command();
      } catch (e) {
        report(e);
      }
    },
    [report],
  );

  // Read when shown; while shown, again on every change the backend announces.
  useEffect(() => {
    if (active) refresh();
  }, [active, refresh]);
  useEffect(() => {
    let stop: (() => void) | null = null;
    let gone = false;
    void onProcessingChanged(() => activeRef.current && refresh()).then((s) => (gone ? s() : (stop = s)));
    return () => {
      gone = true;
      stop?.();
    };
  }, [refresh]);

  const add = useCallback(
    (paths: string[]) => {
      if (paths.length > 0) void withQueue(() => processingAdd(paths));
    },
    [withQueue],
  );

  // Captures dropped on the window while this tab is shown are added (the webview's native drop).
  useEffect(() => {
    if (!active) return;
    let stop: (() => void) | null = null;
    let gone = false;
    void onPathsDropped(add).then((s) => (gone ? s() : (stop = s)));
    return () => {
      gone = true;
      stop?.();
    };
  }, [active, add]);

  const pick = async (picker: () => Promise<string[]>) => {
    try {
      add(await picker());
    } catch (e) {
      report(e);
    }
  };

  const chooseOutput = async () => {
    try {
      const parent = await pickOutputFolder();
      if (parent !== null) await withQueue(() => processingSetOutput(parent));
    } catch (e) {
      report(e);
    }
  };

  const act: Actions = {
    cancel: (id) => void send(() => processingCancel(id)),
    retry: (id, failedOnly) => void send(() => processingRetry(id, failedOnly)),
    remove: (id) => void send(() => processingRemove(id)),
    openLogs: (id) => void send(() => processingOpen("process_logs", id)),
    saveOptions: (id, o) => void withQueue(() => processingSetOptions(id, o)),
  };

  const items = queue?.items ?? [];
  const current = items.find((i) => i.id === selected) ?? items[0] ?? null;
  const { binary, looking, error: lookupError, retry } = useEffectiveBinary(settings.processing.binary);
  const parent = queue?.output_parent ?? null;
  const waiting = items.some((i) => i.state.kind === "queued" || i.state.kind === "validating");
  // Typed options not yet saved would be silently ignored by the run: save or discard them first.
  const canRun = binary !== null && parent !== null && waiting && !unsaved;

  return (
    <div className="proc-tab">
      <div className="proc-toolbar">
        <button type="button" onClick={() => void pick(pickCaptureFolders)}>Add folder…</button>
        <button type="button" onClick={() => void pick(pickCaptureZips)}>Add .zip…</button>
        <span className="proc-muted">or drop captures on this tab</span>
        <span className="proc-spacer" />
        {queue?.running && <span className="proc-tone-running" role="status">Processing…</span>}
        {unsaved && <span className="proc-muted">Save or discard the item's options first</span>}
        <button type="button" className="proc-primary" disabled={!canRun} onClick={() => void send(processingRunQueue)}>Run queue</button>
      </div>
      <div className="proc-output">
        <span className="proc-muted">Output folder: </span>
        {parent === null ? <span className="proc-muted">none chosen</span> : <code>{displaySafe(parent)}</code>}
        <button type="button" onClick={() => void chooseOutput()}>Choose output folder…</button>
      </div>
      {binary === null && !looking && (
        <p className={lookupError === null ? "proc-hint" : "proc-error"}>
          {lookupError === null ? "Choose the TriageSuite binary in Settings before adding a capture." : displaySafe(lookupError)}{" "}
          {lookupError !== null && <button type="button" className="proc-link" onClick={retry}>Look again</button>}{" "}
          {openSettings && (
            <button type="button" className="proc-link" onClick={(e: MouseEvent<HTMLButtonElement>) => openSettings(e.currentTarget)}>Open Settings</button>
          )}
        </p>
      )}
      {binary !== null && parent === null && <p className="proc-hint">Choose an output folder: each run goes into a new folder under it.</p>}
      {error !== null && <p className="proc-error" role="alert">{displaySafe(error)}</p>}
      <div className="proc-body">
        <ul className="proc-queue" role="list" aria-label="Processing queue">
          {items.map((item) => (
            <li key={item.id}>
              <button
                type="button" className="proc-item" data-name={item.name} data-state={item.state.kind}
                aria-current={current?.id === item.id ? "true" : undefined} onClick={() => setSelected(item.id)}
              >
                <span className="proc-item-name">{displaySafe(item.name)}</span>
                <span className={`proc-item-state ${TONE[item.state.kind]}`}>{displaySafe(itemLabel(item))}</span>
              </button>
            </li>
          ))}
        </ul>
        {current === null ? (
          <p className="proc-empty">No captures yet. Add a capture folder or .zip, or drop one here.</p>
        ) : (
          <ItemDetail item={current} zone={summary.display_zone} active={active} act={act} unsaved={unsaved} onDirty={setUnsaved} />
        )}
      </div>
    </div>
  );
}
