// DEV AND TEST ONLY: the mock backend's processing queue, for `backend.ts` to answer the `processing_*` commands from.
// It runs no TriageSuite: it follows the moves of Task 8's state table (`crates/oxl-app/src/processing/queue.rs`) on a
// script chosen by the capture's name, and moves one step each time it is advanced. Tests advance it by hand
// (`advanceMockProcessing`); `npm run dev:mock` advances it on a timer (`setMockProcessingStep`). Every change calls
// `changed`, which `backend.ts` turns into a `processing-changed` event, as the app's manager does.
//
// The script, by the capture's name (case ignored):
//   `invalid` or `empty`   validation finds nothing to run (`invalid`)
//   `blocked`              preflight finds reasons not to run (`blocked`)
//   `partial`              the run exits 5: `srum` failed (`partial`, imported)
//   `damaged`              the run exits 5 with no failed tool: `evtx` read damaged logs in part (`partial`, naming none)
//   `fail`                 the run exits 6 (`failed`, nothing imported)
//   `hayabusa`             `hayabusa` fails but the run exits 0, as an external tool never changes the exit code
//                          (`done` naming it, with Rust's warning)
//   `twice`                one machine collected twice: two hosts named alike, told apart by their output ids
//   `ws01` / `srv01`       the host is that one, which the mock case holds: the re-processing note (ruling P12)
// Anything else runs and exits 0 on host `WS02`. A run's three tools finish one per step (evtx 1234 ms, srum 850 ms,
// hayabusa 65 s), then the item imports.
//
// What it does NOT do: it holds no rule the screen could lean on beyond the moves themselves. It checks no option and
// converts no time; the item folder's stamp is fixed (the mock has no clock).
import type { HostProgress } from "../contract/generated/HostProgress";
import type { ItemOptions } from "../contract/generated/ItemOptions";
import type { ItemState } from "../contract/generated/ItemState";
import type { ItemView } from "../contract/generated/ItemView";
import type { QueueView } from "../contract/generated/QueueView";
import type { RunProgress } from "../contract/generated/RunProgress";
import type { ToolProgress } from "../contract/generated/ToolProgress";

type Fail = (code: "not_found" | "invalid", message: string) => never;

/** The re-processing note's words (`ALREADY_IN_CASE`, after the host's name). */
const ALREADY_IN_CASE = "already in this case; processing again creates a new generation";
/** The fixed stamp of a mock item folder (`<capture>-<stamp>[-n]`, ruling P5). */
const STAMP = "20261214T090000Z";
const TOOLS: readonly { tool: string; duration_ms: number; rows: number | null }[] = [
  { tool: "evtx", duration_ms: 1234, rows: 4210 },
  { tool: "srum", duration_ms: 850, rows: 88 },
  { tool: "hayabusa", duration_ms: 65_000, rows: null },
];

interface MockItem {
  view: ItemView;
  /** The run's step: 0 just spawned, then one tool finished per step. */
  phase: number;
  cancel: boolean;
  log: string;
}

/** The external tools (`EXTERNAL_TOOLS` in `manager.rs`): their failure never changes the suite's exit code. */
const EXTERNAL: ReadonlySet<string> = new Set(["hayabusa", "takajo"]);
const emptyProgress = (): RunProgress => ({ archives: [], hosts: [], exit_code: null, manifest: null });
const has = (item: MockItem, word: string) => item.view.name.toLowerCase().includes(word);
const BUSY: ReadonlySet<ItemState["kind"]> = new Set(["preflight", "running", "importing"]);

export class MockQueue {
  private items: MockItem[] = [];
  private nextId = 1;
  private working = false;
  private quitting = false;
  private dirs = new Set<string>();
  private timer: ReturnType<typeof setTimeout> | null = null;

  constructor(
    private readonly changed: () => void,
    private readonly fail: Fail,
    /** Milliseconds between steps, or `null` to move only when `advance` is called. */
    private stepMs: number | null,
  ) {}

  view(outputParent: string | null): QueueView {
    return { output_parent: outputParent, running: this.working, items: this.items.map((i) => structuredClone(i.view)) };
  }

  setStep(ms: number | null): void {
    this.stepMs = ms;
    this.schedule();
  }

  /** Stops the timer and forgets every item: the case closed. */
  dispose(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    this.items = [];
    this.working = false;
  }

  add(paths: string[], profile: string | null): void {
    if (paths.length === 0) this.fail("invalid", "add 1 to 64 captures at a time");
    for (const p of paths) if (!/^(\/|[A-Za-z]:[\\/]|\\\\)/.test(p)) this.fail("invalid", "a capture path must be absolute");
    for (const capture of paths) {
      const name = capture.split(/[\\/]/).filter((s) => s !== "").pop() ?? capture;
      const options: ItemOptions = { profile, start: null, end: null, only: [], skip: [], skip_hashes: false, jobs: null, heavy_jobs: null };
      this.items.push({
        view: { id: this.nextId++, capture, name, state: { kind: "validating" }, notes: [], warnings: [], options, progress: emptyProgress(), item_dir: null },
        phase: 0,
        cancel: false,
        log: "",
      });
    }
    this.notify();
  }

  private item(id: number): MockItem {
    return this.items.find((i) => i.view.id === id) ?? this.fail("not_found", `no item ${id} in the processing queue`);
  }

  setOptions(id: number, options: ItemOptions): void {
    const item = this.item(id);
    if (BUSY.has(item.view.state.kind)) this.fail("invalid", "the item is being processed; its options are fixed until it ends");
    item.view.options = structuredClone(options);
    this.notify();
  }

  remove(id: number): void {
    const item = this.item(id);
    if (BUSY.has(item.view.state.kind)) this.fail("invalid", "the item is being processed; cancel it first");
    this.items = this.items.filter((i) => i !== item);
    this.notify();
  }

  run(): void {
    if (this.quitting) return;
    this.working = true;
    this.notify();
  }

  cancel(id: number): void {
    const item = this.item(id);
    const kind = item.view.state.kind;
    if (kind === "queued") item.view.state = { kind: "cancelled" };
    else if (kind === "preflight" || kind === "running") item.cancel = true;
    else this.fail("invalid", "only a queued or running item can be cancelled");
    this.notify();
  }

  retry(id: number, failedOnly: boolean): void {
    const item = this.item(id);
    if (!["blocked", "failed", "partial", "cancelled"].includes(item.view.state.kind))
      this.fail("invalid", "only a blocked, failed, partial or cancelled item can be retried");
    item.view.state = { kind: "queued" };
    item.view.item_dir = null;
    item.view.progress = emptyProgress();
    // Rust clears the run's warnings on a retry; the mock's warnings are all the run's.
    item.view.warnings = [];
    item.phase = 0;
    item.cancel = false;
    item.log = failedOnly ? "retry of the failed tools\n" : "";
    this.run();
  }

  logTail(id: number): string {
    return this.item(id).log;
  }

  itemDir(id: number): string | null {
    return this.item(id).view.item_dir;
  }

  /** Appends to an item's log without a queue event, as a run writing its log does (tests). */
  appendLog(id: number, text: string): void {
    this.item(id).log += text;
  }

  /** A confirmed quit (Rust's `quit_confirmed`): nothing new starts, queued and validating items are dropped, the run
   *  is cancelled, and the worker stops once it has ended. */
  quit(): void {
    this.quitting = true;
    this.items = this.items.filter((i) => i.view.state.kind !== "queued" && i.view.state.kind !== "validating");
    for (const i of this.items) if (BUSY.has(i.view.state.kind)) i.cancel = true;
    this.notify();
  }

  /** Moves the queue one step: every validating item is judged, and the item being worked on moves on. */
  advance(): void {
    let moved = false;
    for (const item of this.items) {
      if (item.view.state.kind !== "validating") continue;
      moved = true;
      if (has(item, "invalid") || has(item, "empty")) {
        item.view.state = { kind: "invalid", reason: "validate: no collection run would process was found in the capture" };
        continue;
      }
      item.view.state = { kind: "queued" };
      const host = this.hostOf(item);
      if (host === "WS01" || host === "SRV01") item.view.notes = [`${host}: ${ALREADY_IN_CASE}`];
    }
    if (this.working) moved = this.work() || moved;
    if (moved) this.notify();
  }

  private hostOf(item: MockItem): string {
    if (has(item, "ws01")) return "WS01";
    if (has(item, "srv01")) return "SRV01";
    return "WS02";
  }

  /** One step of the worker; whether anything moved. */
  private work(): boolean {
    const active = this.items.find((i) => BUSY.has(i.view.state.kind));
    if (!active) {
      // After a confirmed quit nothing new starts: the worker ends with the run it was on.
      const next = this.quitting ? undefined : this.items.find((i) => i.view.state.kind === "queued");
      if (next) {
        next.view.state = { kind: "preflight" };
        return true;
      }
      if (this.quitting) {
        this.working = false;
        return true;
      }
      // The worker waits for a capture still being validated, then ends.
      if (this.items.some((i) => i.view.state.kind === "validating")) return false;
      this.working = false;
      return true;
    }
    const v = active.view;
    if (v.state.kind === "preflight") {
      if (active.cancel) v.state = { kind: "cancelled" };
      // As Rust's preflight: no output folder blocks the item (the queue itself starts without one).
      else if (this.parent === null) v.state = { kind: "blocked", findings: ["choose an output folder for this case"] };
      else if (has(active, "blocked"))
        v.state = { kind: "blocked", findings: ["the config has no profile quick", "hayabusa: the rules folder is not there"] };
      else {
        // Preflight made the run's own folder.
        v.item_dir = this.freshDir(active);
        v.state = { kind: "running" };
        active.phase = 0;
        const host = this.hostOf(active);
        const copies = has(active, "twice") ? 2 : 1;
        v.progress.hosts = Array.from({ length: copies }, (_, n): HostProgress => ({
          output_id: `${host}-${n + 1}`, host, capture_type: "kape", status: "running", run_dir: null,
          tools: [{ tool: TOOLS[0].tool, status: "running", duration_ms: 0, rows: null, message: null }],
        }));
        active.log += `run started: ${v.capture}\n`;
      }
      return true;
    }
    if (v.state.kind === "running") {
      if (active.cancel) {
        for (const h of v.progress.hosts) {
          h.status = "cancelled";
          for (const t of h.tools) if (t.status === "running") t.status = "cancelled";
        }
        v.progress.exit_code = 7;
        v.state = { kind: "cancelled" };
        active.log += "run cancelled\n";
        return true;
      }
      const done = TOOLS[active.phase];
      const failed =
        (done.tool === "srum" && has(active, "partial")) || (done.tool === "hayabusa" && has(active, "hayabusa")) || has(active, "fail");
      for (const h of v.progress.hosts) {
        const t = h.tools[active.phase];
        const finished: ToolProgress = {
          ...t, status: failed ? "failed" : "ok", duration_ms: done.duration_ms, rows: failed ? null : done.rows,
          message: failed ? `${done.tool}: the database could not be read`
            : done.tool === "evtx" && has(active, "damaged") ? "1 file(s) damaged, read in part" : null,
        };
        h.tools[active.phase] = finished;
        const next = TOOLS[active.phase + 1];
        if (next) h.tools.push({ tool: next.tool, status: "running", duration_ms: 0, rows: null, message: null });
      }
      active.log += `${done.tool}: ${failed ? "failed" : "ok"}\n`;
      active.phase += 1;
      if (active.phase < TOOLS.length) return true;
      // An external tool's failure never changes the exit code (the suite's own rule).
      const anyFailed = v.progress.hosts.some((h) => h.tools.some((t) => t.status === "failed" && !EXTERNAL.has(t.tool)));
      const exit = has(active, "fail") ? 6 : anyFailed || has(active, "damaged") ? 5 : 0;
      for (const h of v.progress.hosts) h.status = exit === 0 ? "ok" : exit === 5 ? "partial" : "failed";
      v.progress.exit_code = exit;
      v.state = exit === 6 ? { kind: "failed", exit_code: 6, message: "TriageSuite exited 6: every artifact failed" } : { kind: "importing" };
      return true;
    }
    // importing
    const failed = [...new Set(v.progress.hosts.flatMap((h) => h.tools.filter((t) => t.status === "failed").map((t) => t.tool)))].sort();
    if (v.progress.exit_code === 5) v.state = { kind: "partial", failed };
    else {
      v.state = { kind: "done", failed };
      // Rust's `done_warning` (`crates/oxl-app/src/processing/queue.rs`).
      if (failed.length > 0) v.warnings.push(`these tools failed: ${failed.join(", ")} (see their rows; the run still exited 0)`);
    }
    return true;
  }

  /** A new item folder under the case's output parent: every run gets its own. */
  private freshDir(item: MockItem): string {
    const base = `${this.parent}/${item.view.name.replace(/\.zip$/i, "")}-${STAMP}`;
    let dir = base;
    for (let n = 1; this.dirs.has(dir); n++) dir = `${base}-${n}`;
    this.dirs.add(dir);
    return dir;
  }

  /** The output parent the worker makes folders under, set by `backend.ts` from the settings. */
  parent: string | null = null;

  /** Announces a change (and keeps the timer going while there is work). */
  notify(): void {
    this.changed();
    this.schedule();
  }

  private schedule(): void {
    if (this.stepMs === null || this.timer !== null) return;
    const pending = this.items.some((i) => i.view.state.kind === "validating") || this.working;
    if (!pending) return;
    this.timer = setTimeout(() => {
      this.timer = null;
      this.advance();
    }, this.stepMs);
  }
}
