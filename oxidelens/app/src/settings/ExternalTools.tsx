// Hayabusa and Takajo in the settings dialog's Processing section: what a run would use, as `config check` found it,
// the buttons that have the suite install or update both, from GitHub or from release zips (`tools_install`), and, for
// a managed Hayabusa, the one that updates its rules (`tools_update_rules`). None works while the processing queue
// does: a run starts Hayabusa several times and must find the same version and rules each time.
//
// GitHub is asked only when *Install*, *Update* or *Update rules* is pressed: the rows come from the config check, which stays off the
// network, and `tools_status`, which asks for the latest versions, is not called. The install itself is the shell's
// (`ToolsInstall`), so it goes on when the dialog closes and is shown again when it reopens.
import { useEffect, useRef, useState, useSyncExternalStore } from "react";
import { onProcessingChanged, processingState } from "../api";
import type { BinSource } from "../contract/generated/BinSource";
import type { ConfigFinding } from "../contract/generated/ConfigFinding";
import type { ConfigReport } from "../contract/generated/ConfigReport";
import type { ConfigTool } from "../contract/generated/ConfigTool";
import { pickToolZips } from "../dialogs";
import { displaySafe } from "../text";
import Findings from "./Findings";
import { TOOLS, type ToolsInstall } from "./toolsInstall";

const SOURCE_LABEL: Record<BinSource, string> = {
  managed: "managed install",
  config: "from your config",
  path: "found on PATH",
  unknown: "from a place this OxideLens does not know",
};

/** How old the tool's rules are, in the suite's own words (its `rules_age` finding), or else the newest rule's time. */
function rulesAge(tool: ConfigTool, findings: readonly ConfigFinding[]): string | null {
  const age = findings.find((f) => f.code === "rules_age" && f.tool === tool.tool);
  return age?.message ?? (tool.rules_newest_utc && `newest rule ${tool.rules_newest_utc}`);
}

/** The number in the line a tool answers `--version` with, or the whole line when it has none. */
const versionIn = (line: string) => /\d+(?:\.\d+)+(?:-[0-9A-Za-z.]+)?/.exec(line)?.[0] ?? line;

/** One tool in words: its version, where a run finds it and how old its rules are. */
function describe(key: string, report: ConfigReport | null): string {
  const tool = report?.tools.find((t) => t.tool === key);
  if (!report || !tool) return "not known";
  if (!tool.enabled) return "not used by your config";
  // With a config it may be the config's `bin` that is gone, and then installing the tool does not change this.
  if (tool.bin === null) return report.config === null ? "not installed" : "not found";
  return [
    tool.version === null ? "version not known" : versionIn(tool.version),
    tool.bin_source && SOURCE_LABEL[tool.bin_source],
    rulesAge(tool, report.findings),
  ].filter(Boolean).join(", ");
}

/** Whether the open case's processing queue works, kept current; `null` until that is known. */
function useQueueRunning(): boolean | null {
  const [running, setRunning] = useState<boolean | null>(null);
  useEffect(() => {
    let live = true;
    let stop: (() => void) | null = null;
    let latest = 0;
    const read = () => {
      const mine = ++latest;
      const answer = (r: boolean) => live && mine === latest && setRunning(r);
      // A queue that cannot be read must not keep the buttons off for good.
      processingState().then((q) => answer(q.running), () => answer(false));
    };
    read();
    // Without the announcements, what was read when the dialog opened holds.
    onProcessingChanged(read).then((s) => (live ? (stop = s) : s()), () => {});
    return () => {
      live = false;
      stop?.();
    };
  }, []);
  return running;
}

export default function ExternalTools({
  binary, canInstall, hasConfig, checking, report, problem, installer, onInstalled,
}: {
  /** The TriageSuite binary, once it checked out; `null` draws nothing (an install under way is kept). */
  binary: string | null;
  /** The binary has the `tools` commands. An older one has no buttons, and rows only with a config to check. */
  canInstall: boolean;
  hasConfig: boolean;
  checking: boolean;
  /** The config check's report, whose tools are empty when it did not get as far; `null` while there is none. */
  report: ConfigReport | null;
  /** Why the check gave no report, when nothing else in the section says so. */
  problem: string | null;
  /** The shell's, so that an install outlives the dialog. */
  installer: ToolsInstall;
  /** An install ended, however it went: the tools are to be checked again. */
  onInstalled(): void;
}) {
  const install = useSyncExternalStore(installer.subscribe, installer.current);
  const running = install?.state === "running";
  const queueRunning = useQueueRunning();
  const blocked = running || queueRunning !== false;
  const result = useRef<HTMLDivElement>(null);

  // An install that was seen running has ended: what a run would use may have changed, however it went.
  const wasRunning = useRef(running);
  const refresh = useRef(onInstalled);
  useEffect(() => {
    refresh.current = onInstalled;
  });
  useEffect(() => {
    if (wasRunning.current && !running) refresh.current();
    wasRunning.current = running;
  }, [running]);

  // The buttons are disabled while an install runs: focus stays in the dialog rather than falling to the page.
  useEffect(() => {
    if (running) result.current?.focus();
  }, [running]);

  if (binary === null || (!canInstall && !hasConfig)) return null;

  const importZips = async () => {
    let zips: string[];
    try {
      zips = await pickToolZips();
    } catch (e) {
      installer.failed(e);
      return;
    }
    if (zips.length > 0) await installer.start(binary, zips);
  };

  // The install's findings are about the managed tools under the suite's defaults, the config's about what it names, so
  // only those the section shows already are left out. Which those are is known once the check after the install is in.
  const shown = (f: ConfigFinding) =>
    hasConfig
      ? (report?.findings.some((c) => c.tool === f.tool && c.key === f.key && c.message === f.message) ?? false)
      : f.code === "rules_age" && f.tool !== null && describe(f.tool, report).includes(f.message);
  const findings = install?.state === "done" && !checking ? install.findings.filter((f) => !shown(f)) : [];

  const verb = report?.tools.some((t) => t.bin_source === "managed") ? "Update" : "Install";
  const hasRules = report?.tools.some((t) => t.tool === "hayabusa" && t.bin_source === "managed") ?? false;
  return (
    <div className="settings-row">
      <ul role="list" aria-label="Hayabusa and Takajo" className="settings-tools">
        {TOOLS.map(({ key, label }) => (
          <li key={key}>
            <span className="settings-tool-name">{label}</span>
            <span>{checking ? "Checking…" : displaySafe(describe(key, report))}</span>
          </li>
        ))}
      </ul>
      {problem !== null && <div className="settings-error">{displaySafe(problem)}</div>}
      {canInstall && (
        <>
          <div className="settings-actions">
            <button type="button" aria-label={`${verb} Hayabusa and Takajo`} disabled={blocked} onClick={() => void installer.start(binary, null)}>{verb}</button>
            {hasRules && <button type="button" disabled={blocked} onClick={() => void installer.updateRules(binary)}>Update rules</button>}
            <button type="button" disabled={blocked} onClick={() => void importZips()}>Import zips…</button>
          </div>
          {queueRunning && <div className="settings-hint">The tools and rules cannot be changed while the processing queue runs.</div>}
          <div ref={result} role="status" aria-label="Hayabusa and Takajo install" tabIndex={-1} className="settings-hint">
            {install?.state === "running" && (
              <>
                {install.what === "rules" ? "Updating Hayabusa's rules…" : "Installing…"}
                {install.progress !== null && <span className="settings-note">{displaySafe(install.progress)}</span>}
              </>
            )}
            {install?.state === "done" && install.lines.map((l, i) => (
              <div key={i} className={l.error ? "settings-error" : undefined}>{displaySafe(l.text)}</div>
            ))}
            <Findings label="Install findings" findings={findings} />
          </div>
        </>
      )}
    </div>
  );
}
