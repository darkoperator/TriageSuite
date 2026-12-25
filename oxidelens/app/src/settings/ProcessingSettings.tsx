// The settings dialog's Processing section: the TriageSuite binary, the config (TOML) and the default profile, each
// checked by the backend running the suite (`processing_check_binary`, `processing_check_config`). The TOML is never
// edited here: *Open in editor* asks the backend to open the configured file (`processing_open("config")`, which names
// no path), and *Create from example* has it write the public example to a new file, which then becomes the config.
//
// Every change is a whole `processing` object through the shell's settings queue (`save`, whose refusal is shown
// here, and whose landing *Open in editor* waits for, so it opens the path just typed). A typed path is saved,
// and so checked, once it has settled for `SETTLE_MS` (or on Enter, on leaving the field, or when the dialog closes):
// a check runs the suite, so it never runs per keystroke. A change to the binary checks the binary and the config
// (the config is checked by that binary); a change to the config or the profile checks the config. *Check* re-runs
// one by hand, after the binary was rebuilt or the TOML edited. Only the latest check of each kind is shown.
//
// With no path saved, the installed TriageSuite is the binary (`useEffectiveBinary`); a saved path that differs from
// it stays until *Use installed* clears it.
//
// Without a config, a binary with the suite's `tools` commands checks the defaults, for the tool rows alone
// (`ExternalTools`: Hayabusa and Takajo, and the buttons that install them).
import { useCallback, useEffect, useRef, useState, type KeyboardEvent } from "react";
import { processingCheckBinary, processingCheckConfig, processingCreateConfigFromExample, processingOpen } from "../api";
import type { BinaryCheck } from "../contract/generated/BinaryCheck";
import type { ConfigReport } from "../contract/generated/ConfigReport";
import type { ProcessingSettings as Processing } from "../contract/generated/ProcessingSettings";
import { pickConfigFile, pickConfigSavePath, pickSuiteBinary } from "../dialogs";
import { useEffectiveBinary } from "../processing/useEffectiveBinary";
import { displaySafe } from "../text";
import type { SettingsReply } from "../contract/generated/SettingsReply";
import ExternalTools from "./ExternalTools";
import Findings from "./Findings";
import { messageOf } from "./messageOf";
import type { SettingsPatch } from "./Settings";
import type { ToolsInstall } from "./toolsInstall";

/** How long a typed path must stay unchanged before it is saved and checked. */
export const SETTLE_MS = 500;

type PathField = "binary" | "config";
type Outcome<T> = { ok: true; value: T } | { ok: false; message: string };
/** A check's outcome, with the inputs it was for: one for older inputs is not shown. */
type Result<T> = { key: string; outcome: Outcome<T> };

function count(n: number, one: string) {
  return `${n} ${one}${n === 1 ? "" : "s"}`;
}

/** One line for a config report: its errors and warnings counted, or that it found none. */
function summary(report: ConfigReport): string {
  const errors = report.findings.filter((f) => f.severity === "error").length;
  const warnings = report.findings.filter((f) => f.severity === "warning").length;
  if (errors === 0 && warnings === 0) return "No problems found";
  return [errors > 0 && count(errors, "error"), warnings > 0 && count(warnings, "warning")].filter(Boolean).join(", ");
}

/** Runs `check` whenever `key` changes (`null`: nothing to check) and keeps its outcome under the key it ran for. */
function useCheck<T>(key: string | null, check: () => Promise<T>): Result<T> | null {
  const [result, setResult] = useState<Result<T> | null>(null);
  const run = useRef(check);
  useEffect(() => {
    run.current = check;
  });
  useEffect(() => {
    if (key === null) return;
    let live = true;
    run.current().then(
      (value) => live && setResult({ key, outcome: { ok: true, value } }),
      (e: unknown) => live && setResult({ key, outcome: { ok: false, message: messageOf(e) } }),
    );
    return () => {
      live = false;
    };
  }, [key]);
  return result;
}

export default function ProcessingSettings({
  processing, toolsInstall, save, onError,
}: {
  processing: Processing;
  toolsInstall: ToolsInstall;
  save(patch: SettingsPatch): Promise<SettingsReply>;
  /** The shell's error report: a refusal that arrives after the dialog closed is shown there. */
  onError(e: unknown): void;
}) {
  // The latest processing settings, for a change made before the next render (a settled path after a pick).
  const latest = useRef(processing);
  useEffect(() => {
    latest.current = processing;
  }, [processing]);

  // The latest processing write: true once it has landed, false when it was refused (the shell then puts the saved
  // settings back, and `refusal` says why). A refusal is answered once: a click that waited on that write opens
  // nothing, and the next one opens the saved path.
  const lastWrite = useRef<Promise<boolean>>(Promise.resolve(true));
  const [refusal, setRefusal] = useState<string | null>(null);
  // Cleared when the dialog closes: a refusal after that goes to the shell's report, since nothing here shows it.
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const change = useCallback(
    (next: Partial<Processing>) => {
      const merged = { ...latest.current, ...next };
      if (merged.binary === latest.current.binary && merged.config === latest.current.config && merged.profile === latest.current.profile)
        return;
      latest.current = merged;
      const write = save({ processing: merged }).then(
        () => {
          if (lastWrite.current === write) setRefusal(null);
          return true;
        },
        (e: unknown) => {
          if (!mounted.current) onError(e);
          else if (lastWrite.current === write) {
            setRefusal(messageOf(e));
            lastWrite.current = Promise.resolve(true);
          }
          return false;
        },
      );
      lastWrite.current = write;
    },
    [save, onError],
  );

  // What the path fields show: the saved path, or what is being typed. A saved path that changes (a pick, *Create
  // from example*, a refused write put back) replaces the field's text.
  const [text, setText] = useState({ binary: processing.binary ?? "", config: processing.config ?? "" });
  const [seen, setSeen] = useState({ binary: processing.binary, config: processing.config });
  if (seen.binary !== processing.binary || seen.config !== processing.config) {
    setSeen({ binary: processing.binary, config: processing.config });
    setText({
      binary: seen.binary !== processing.binary ? (processing.binary ?? "") : text.binary,
      config: seen.config !== processing.config ? (processing.config ?? "") : text.config,
    });
  }

  // A typed path waiting to settle.
  const pending = useRef<{ field: PathField; value: string; timer: ReturnType<typeof setTimeout> } | null>(null);
  const commit = useCallback(
    (field: PathField, value: string) => change({ [field]: value === "" ? null : value }),
    [change],
  );
  const flush = useCallback(() => {
    const p = pending.current;
    if (!p) return;
    clearTimeout(p.timer);
    pending.current = null;
    commit(p.field, p.value);
  }, [commit]);
  const flushRef = useRef(flush);
  useEffect(() => {
    flushRef.current = flush;
  });
  // Closing the dialog saves what was typed.
  useEffect(() => () => flushRef.current(), []);

  const typed = (field: PathField, value: string) => {
    setText((t) => ({ ...t, [field]: value }));
    if (pending.current && pending.current.field !== field) flush();
    if (pending.current) clearTimeout(pending.current.timer);
    pending.current = { field, value, timer: setTimeout(flush, SETTLE_MS) };
  };
  const picked = (field: PathField, value: string | null) => {
    if (value === null) return;
    if (pending.current?.field === field) {
      clearTimeout(pending.current.timer);
      pending.current = null;
    }
    flush();
    setText((t) => ({ ...t, [field]: value }));
    commit(field, value);
  };
  const enterSaves = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter") {
      e.preventDefault();
      flush();
    }
  };

  // The checks: each keyed by what it checks and by its *Check* presses.
  const [binaryRuns, setBinaryRuns] = useState(0);
  const [configRuns, setConfigRuns] = useState(0);
  const { config, profile } = processing;
  // What is checked and worked with: the saved path, or the installed suite when none is saved.
  const { binary, found, saved, looking, error: lookupError, retry } = useEffectiveBinary(processing.binary);
  const binaryKey = binary === null ? null : JSON.stringify([binary, binaryRuns]);
  const configKey = binary === null || config === null ? null : JSON.stringify([binary, config, profile, binaryRuns, configRuns]);
  const binaryResult = useCheck<BinaryCheck>(binaryKey, () => processingCheckBinary(binary!));
  const configResult = useCheck<ConfigReport>(configKey, () => processingCheckConfig(binary!, config!, profile));
  const binaryOutcome = binaryResult && binaryResult.key === binaryKey ? binaryResult.outcome : null;
  const configOutcome = configResult && configResult.key === configKey ? configResult.outcome : null;
  // The defaults have no profiles, so the saved one is not checked with them.
  const usable = binaryOutcome?.ok && binaryOutcome.value.ok ? binaryOutcome.value : null;
  const defaultsKey = config === null && usable?.tools ? JSON.stringify([binary, binaryRuns, configRuns]) : null;
  const defaultsResult = useCheck<ConfigReport>(defaultsKey, () => processingCheckConfig(binary!, null, null));
  const defaultsOutcome = defaultsResult && defaultsResult.key === defaultsKey ? defaultsResult.outcome : null;
  const toolsOutcome = config === null ? defaultsOutcome : configOutcome;

  // What *Open in editor* or *Create from example* last said; any later change clears it.
  const [note, setNote] = useState<{ key: string | null; message: string } | null>(null);
  const shownNote = note && note.key === configKey ? note.message : null;

  const openInEditor = async () => {
    setNote(null);
    // A typed path not yet saved is saved first, and the backend asked only once it holds it.
    flush();
    if (!(await lastWrite.current)) return;
    try {
      await processingOpen("config", null);
    } catch (e) {
      setNote({ key: configKey, message: messageOf(e) });
    }
  };
  const createFromExample = async () => {
    const path = await pickConfigSavePath();
    if (path === null) return;
    setNote(null);
    try {
      await processingCreateConfigFromExample(path);
    } catch (e) {
      setNote({ key: configKey, message: messageOf(e) });
      return;
    }
    picked("config", path);
  };

  // The profiles offered: the TOML's (from the latest report, kept while the next check runs so the list does not
  // empty under the picker), and the saved one even when the TOML does not have it.
  const profiles = configResult?.outcome.ok ? [...configResult.outcome.value.profiles] : [];
  if (profile !== null && !profiles.includes(profile)) profiles.push(profile);

  // Offered, never taken by itself: the installed suite, when the saved path is another.
  const other = saved !== null && found !== null && found.path !== saved ? found : null;
  // A button that removes itself hands focus to the field, so that it stays in the dialog.
  const binaryInput = useRef<HTMLInputElement>(null);
  const lookAgain = () => {
    binaryInput.current?.focus();
    retry();
  };
  const useInstalled = () => {
    binaryInput.current?.focus();
    // What is still being typed is saved first, so that it does not come back over the cleared path.
    flush();
    setText((t) => ({ ...t, binary: "" }));
    change({ binary: null });
  };

  let binaryStatus: { text: string; error: boolean };
  if (binary === null && lookupError !== null) binaryStatus = { text: lookupError, error: true };
  else if (binary === null) binaryStatus = { text: looking ? "Looking for an installed TriageSuite…" : "Choose the TriageSuite binary that processes captures.", error: false };
  else if (saved === null && found !== null && (binaryOutcome === null || (binaryOutcome.ok && binaryOutcome.value.ok)))
    binaryStatus = { text: `found: ${found.path} (installed), TriageSuite ${found.version ?? "(version not given)"}`, error: false };
  else if (binaryOutcome === null) binaryStatus = { text: "Checking…", error: false };
  else if (!binaryOutcome.ok) binaryStatus = { text: binaryOutcome.message, error: true };
  else if (!binaryOutcome.value.ok) binaryStatus = { text: binaryOutcome.value.message ?? "This TriageSuite cannot be used.", error: true };
  else binaryStatus = { text: `TriageSuite ${binaryOutcome.value.version ?? "(version not given)"}`, error: false };

  let configStatus: { text: string; error: boolean };
  if (config === null) configStatus = { text: "No config: a run uses the suite's defaults.", error: false };
  else if (binary === null) configStatus = { text: "Choose the binary to check the config.", error: false };
  else if (configOutcome === null) configStatus = { text: "Checking…", error: false };
  else if (!configOutcome.ok) configStatus = { text: configOutcome.message, error: true };
  else configStatus = { text: summary(configOutcome.value), error: configOutcome.value.findings.some((f) => f.severity === "error") };
  const findings = configOutcome?.ok ? configOutcome.value.findings : [];

  return (
    <section className="settings-section" aria-labelledby="settings-processing-title">
      <h3 id="settings-processing-title" className="settings-subtitle">Processing</h3>
      {refusal !== null && <div className="settings-error" role="alert" aria-label="Processing settings not saved">{displaySafe(refusal)}</div>}

      <div className="settings-row">
        <label htmlFor="settings-binary">TriageSuite binary</label>
        <input id="settings-binary" ref={binaryInput} type="text" spellCheck={false} aria-invalid={binaryStatus.error} value={text.binary}
          onChange={(e) => typed("binary", e.target.value)} onBlur={flush} onKeyDown={enterSaves} />
        <button type="button" aria-label="Choose TriageSuite binary" onClick={async () => picked("binary", await pickSuiteBinary())}>
          Choose…
        </button>
        <button type="button" aria-label="Check TriageSuite binary" disabled={binary === null} onClick={() => setBinaryRuns((n) => n + 1)}>
          Check
        </button>
        <div role="status" aria-label="Binary check" className={binaryStatus.error ? "settings-error" : "settings-hint"}>
          {displaySafe(binaryStatus.text)}
        </div>
        {lookupError !== null && (
          <>
            {/* With a saved path the status is that path's: the failed lookup has its own line. */}
            {binary !== null && <div className="settings-error">{displaySafe(lookupError)}</div>}
            <div className="settings-actions">
              <button type="button" onClick={lookAgain}>Look again</button>
            </div>
          </>
        )}
        {other !== null && (
          <>
            <div className="settings-hint">
              {displaySafe(`An installed TriageSuite ${other.version === null ? "" : `${other.version} `}is at ${other.path}`)}
            </div>
            <div className="settings-actions">
              <button type="button" onClick={useInstalled}>Use installed</button>
            </div>
          </>
        )}
      </div>

      <div className="settings-row">
        <label htmlFor="settings-config">Config (TOML)</label>
        <input id="settings-config" type="text" spellCheck={false} aria-invalid={configStatus.error} value={text.config}
          onChange={(e) => typed("config", e.target.value)} onBlur={flush} onKeyDown={enterSaves} />
        <button type="button" aria-label="Choose config" onClick={async () => picked("config", await pickConfigFile())}>
          Choose…
        </button>
        <button type="button" aria-label="Check config" disabled={configKey === null} onClick={() => setConfigRuns((n) => n + 1)}>
          Check
        </button>
        <div className="settings-actions">
          <button type="button" disabled={config === null} onClick={() => void openInEditor()}>Open in editor</button>
          <button type="button" onClick={() => void createFromExample()}>Create from example</button>
        </div>
        <div role="status" aria-label="Config check" className={configStatus.error || shownNote !== null ? "settings-error" : "settings-hint"}>
          {displaySafe(configStatus.text)}
          {shownNote !== null && <span className="settings-note">{displaySafe(shownNote)}</span>}
        </div>
        <Findings label="Config findings" findings={findings} />
      </div>

      <ExternalTools
        binary={usable && binary} canInstall={usable?.tools ?? false} hasConfig={config !== null} checking={toolsOutcome === null}
        report={toolsOutcome?.ok ? toolsOutcome.value : null}
        problem={defaultsOutcome && !defaultsOutcome.ok ? defaultsOutcome.message : null}
        installer={toolsInstall} onInstalled={() => setConfigRuns((n) => n + 1)}
      />

      <div className="settings-row">
        <label htmlFor="settings-profile">Default profile</label>
        <select id="settings-profile" value={profile ?? ""} onChange={(e) => change({ profile: e.target.value === "" ? null : e.target.value })}>
          <option value="">None</option>
          {profiles.map((p) => (
            <option key={p} value={p}>{displaySafe(p)}</option>
          ))}
        </select>
      </div>
    </section>
  );
}
