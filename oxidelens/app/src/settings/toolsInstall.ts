// The one install or update of Hayabusa and Takajo (`tools_install`), or update of Hayabusa's rules
// (`tools_update_rules`), kept by the shell above the settings dialog: it goes on when the dialog closes, and a dialog
// opened again meanwhile shows it running (`ExternalTools` reads the state with `useSyncExternalStore`). It cannot be
// cancelled.
import { onToolsProgress, toolsInstall, toolsUpdateRules } from "../api";
import type { ConfigFinding } from "../contract/generated/ConfigFinding";
import type { InstallReport } from "../contract/generated/InstallReport";
import type { RulesOutcome } from "../contract/generated/RulesOutcome";
import type { ToolOutcome } from "../contract/generated/ToolOutcome";
import { messageOf } from "./messageOf";

export const TOOLS = [{ key: "hayabusa", label: "Hayabusa" }, { key: "takajo", label: "Takajo" }] as const;
const labelOf = (key: string) => TOOLS.find((t) => t.key === key)?.label ?? key;

/** One thing an install did, in words. */
export type Line = { text: string; error: boolean };

const plain = (text: string): Line => ({ text, error: false });

function toolLine(t: ToolOutcome, rulesUntouched: boolean): Line {
  const name = labelOf(t.tool);
  const version = t.version ?? "(version not given)";
  switch (t.status) {
    case "installed":
      return { text: `${name} ${version} installed`, error: false };
    case "updated":
      return { text: t.previous === null ? `${name} updated to ${version}` : `${name} updated from ${t.previous} to ${version}`, error: false };
    case "current":
      // Rules are updated apart from releases, so this must not read as "everything is up to date".
      return plain(`${name} ${version} was already installed${t.tool === "hayabusa" && rulesUntouched ? "; its rules were not updated" : ""}`);
    case "unavailable":
      // A run does without Takajo, so only a missing Hayabusa is an error, as it is to the suite.
      return { text: `${name} was not installed: ${t.message ?? "there is no release for this platform"}`, error: t.tool === "hayabusa" };
    case "failed":
      return { text: `${name} was not installed: ${t.message ?? "the suite did not say why"}`, error: true };
    case "unknown":
      return { text: `${name}: ${t.message ?? "the suite's answer is not one this OxideLens knows"}`, error: false };
  }
}

function rulesLine(r: RulesOutcome): Line {
  if (r.status === "updated") return { text: "Hayabusa's rules updated", error: false };
  if (r.status === "unknown") return { text: `Hayabusa's rules: ${r.message ?? "the suite's answer is not one this OxideLens knows"}`, error: false };
  return { text: `Hayabusa's rules were not updated: ${r.message ?? "the suite did not say why"}`, error: r.status === "failed" };
}

/**
 * What an install did, a line for each thing. The SHA-256 of a zip the analyst brought (`imported`) follows its line,
 * to compare with the published one: nothing else vouches for that zip, while a download was checked already.
 */
function linesOf(report: InstallReport, imported: boolean): Line[] {
  const hash = (what: string, sha256: string | null) => (imported && sha256 !== null ? [plain(`SHA-256 of ${what}: ${sha256}`)] : []);
  const lines = [
    ...report.tools.flatMap((t) => [toolLine(t, report.rules === null), ...hash(`the ${labelOf(t.tool)} zip`, t.sha256)]),
    ...(report.rules ? [rulesLine(report.rules), ...hash("the rules archive", report.rules.sha256)] : []),
    ...report.refused.flatMap((zip) => [{ text: zip.message || `${zip.file} was refused`, error: true }, ...hash(zip.file, zip.sha256)]),
  ];
  return lines.length > 0 ? lines : [{ text: "Nothing was installed", error: false }];
}

export type Install =
  | { state: "running"; what: "tools" | "rules"; /** The suite's latest line, untrusted text. */ progress: string | null }
  | Done;
type Done = { state: "done"; lines: Line[]; findings: ConfigFinding[] };

export class ToolsInstall {
  private install: Install | null = null;
  private readonly listeners = new Set<() => void>();

  /** `onError` reports a failure that no open dialog shows. */
  constructor(private readonly onError: (e: unknown) => void) {}

  subscribe = (l: () => void): (() => void) => {
    this.listeners.add(l);
    return () => {
      this.listeners.delete(l);
    };
  };

  /** `null` when there is nothing to show. */
  current = (): Install | null => this.install;

  /** Installs or updates both tools: from GitHub when `from` is null, otherwise from those zips alone. */
  start = (binary: string, from: string[] | null): Promise<void> =>
    this.run("tools", async () => {
      const report = await toolsInstall(binary, from);
      return { state: "done", lines: linesOf(report, from !== null), findings: report.findings };
    });

  /** Updates the managed Hayabusa's rules from GitHub, which an update of the tools does only with a new version. */
  updateRules = (binary: string): Promise<void> =>
    this.run("rules", async () => ({ state: "done", lines: [rulesLine(await toolsUpdateRules(binary, null))], findings: [] }));

  private run = async (what: "tools" | "rules", work: () => Promise<Done>): Promise<void> => {
    if (this.install?.state === "running") {
      this.onError(new Error("Hayabusa and Takajo are already being installed or updated"));
      return;
    }
    this.set({ state: "running", what, progress: null });
    // Without progress an install still works, and still says how it ended.
    const stop = await onToolsProgress(({ line }) => this.set({ state: "running", what, progress: line })).catch(() => () => {});
    let done: Done;
    try {
      done = await work();
    } catch (e) {
      done = { state: "done", lines: [{ text: messageOf(e), error: true }], findings: [] };
    }
    stop();
    this.end(done);
  };

  /** An install that could not be started, for `e`. One that runs is left as it is. */
  failed = (e: unknown): void => {
    if (this.install?.state === "running") this.onError(e);
    else this.end({ state: "done", lines: [{ text: messageOf(e), error: true }], findings: [] });
  };

  /** The dialog closed: a result it showed is not shown again. One that runs is kept. */
  dismiss = (): void => {
    if (this.install?.state === "done") this.set(null);
  };

  private end(done: Done): void {
    const failures = done.lines.filter((l) => l.error).map((l) => l.text);
    if (this.listeners.size === 0 && failures.length > 0) this.onError(new Error(failures.join("; ")));
    this.set(done);
  }

  private set(install: Install | null): void {
    this.install = install;
    for (const l of [...this.listeners]) l();
  }
}
