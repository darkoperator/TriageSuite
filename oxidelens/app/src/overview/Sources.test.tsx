// The Overview's loaded sources and their *Remove*: the confirmation both ways (with and without annotations to
// orphan), a refusal for annotations added after the preview, the action off while a job holds the writer, and an open
// tab of a dataset that leaves the case. Through the real `api.ts` against the mock backend, which removes a source as
// the app does (`source_removal_preview`, `source_remove`).
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CaseSummary } from "../contract/generated/CaseSummary";
import type { RemovalPreview } from "../contract/generated/RemovalPreview";
import { mockCall } from "../mock/backend";
import { removalText, removedNote } from "./Sources";
import Shell from "../shell/Shell";
import { callsOf, emitEvent, overrideCommand } from "../test/backend";
import { displaySafe } from "../text";

vi.mock("../dialogs", () => ({
  pickNewCasePath: vi.fn(),
  pickCaseFile: vi.fn(),
  pickRunFolder: vi.fn(),
  pickCsvFile: vi.fn(),
  pickRecordExportPath: vi.fn(),
}));

beforeEach(() => localStorage.clear());
afterEach(() => vi.restoreAllMocks());

/** The two runs the recorded summary lists: the first feeds the recorded datasets, the second the generated ones. */
const FIRST = "/fixture/run-20260101000000-aaaa";
const SECOND = "/fixture/run-20260104000000-dddd";

async function openRecent() {
  const user = userEvent.setup();
  render(<Shell />);
  await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
  await screen.findByRole("tab", { name: "Overview" });
  return user;
}

const sourcesTable = () => within(screen.getByRole("tabpanel", { name: "Overview" })).getByRole("table", { name: "Loaded sources" });
const removeButton = (path: string) => within(sourcesTable()).getByRole("button", { name: `Remove ${path}` });
const dialog = () => screen.findByRole("alertdialog", { name: "Remove source?" });
const preview = (id: number) => mockCall<RemovalPreview>("source_removal_preview", { queryId: `t-${id}`, slot: "t", id });

describe("loaded sources", () => {
  it("lists_each_live_source_and_removes_one_with_no_annotations", async () => {
    const user = await openRecent();
    expect(within(sourcesTable()).getAllByRole("row")).toHaveLength(3);
    expect((await preview(1)).annotations).toEqual({ orphaned_marks: 0, orphaned_tags: 0, orphaned_notes: 0, orphaned_evidence: 0, warnings: [] });

    await user.click(removeButton(FIRST));
    const d = await dialog();
    expect(d.textContent).toContain(`Remove the run ${FIRST} from the case?`);
    expect(d.textContent).toContain("Its rows leave the case from 4 datasets (");
    expect(d.textContent).toContain("The run folder on disk is not changed.");
    expect(d.textContent).not.toContain("source removed");
    await user.click(within(d).getByRole("button", { name: "Remove" }));

    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(callsOf("source_remove").map((c) => c.args)).toEqual([{ id: 1, confirmOrphans: false }]);
    await waitFor(() => expect(within(sourcesTable()).queryByRole("button", { name: `Remove ${FIRST}` })).toBeNull());
    expect(screen.getByRole("status", { name: "" }).textContent ?? "").toContain(`Removed ${FIRST}.`);
    expect(screen.getByText(/hosts · 1 sources ·/)).toBeInTheDocument();
  });

  it("names_a_trace_by_its_folder", async () => {
    overrideCommand("case_summary", async (args) => {
      const real = await mockCall<CaseSummary>("case_summary", args);
      const trace = { ...real.sources[0], id: 7, kind: "trace", path: "/out/trace/WS01-1", run_id: "WS01-1\u202E" };
      return { ...real, sources: [...real.sources, trace] };
    });
    await openRecent();
    act(() => emitEvent("case-changed", { kinds: ["sources"], generation: 50 }));
    await waitFor(() => expect(removeButton("/out/trace/WS01-1")).toBeInTheDocument());
    const row = removeButton("/out/trace/WS01-1").closest("tr")!;
    expect(within(row).getAllByRole("cell")[0].textContent).toBe(`trace ${displaySafe("WS01-1\u202E")}`);
  });

  it("keep_it_removes_nothing", async () => {
    const user = await openRecent();
    await user.click(removeButton(FIRST));
    await user.click(within(await dialog()).getByRole("button", { name: "Keep it" }));
    expect(screen.queryByRole("alertdialog")).toBeNull();
    expect(callsOf("source_remove")).toHaveLength(0);
    expect(removeButton(FIRST)).toBeInTheDocument();
  });

  it("annotations_on_its_rows_are_counted_and_the_confirmation_orphans_them", async () => {
    const user = await openRecent();
    const counts = (await preview(2)).annotations;
    const total = counts.orphaned_marks + counts.orphaned_tags + counts.orphaned_notes + counts.orphaned_evidence;
    expect(total).toBeGreaterThan(1);

    await user.click(removeButton(SECOND));
    const d = await dialog();
    expect(d.textContent).toContain(`${total} annotations sit on its rows`);
    expect(d.textContent).toContain(`${counts.orphaned_marks} mark`);
    expect(d.textContent).toContain('will show as "source removed"');
    expect(d.textContent).toContain("from 2 datasets (mock_events, mock_hayabusa)");
    await user.click(within(d).getByRole("button", { name: "Remove and orphan them" }));

    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(callsOf("source_remove").map((c) => c.args)).toEqual([{ id: 2, confirmOrphans: true }]);
    await waitFor(() => expect(screen.getByText(new RegExp(`${total} annotations now show as "source removed"`))).toBeInTheDocument());
  });

  it("a_refusal_for_annotations_added_after_the_preview_asks_again_with_their_count", async () => {
    // The first preview saw none (the annotations came after it); the removal is refused, and the dialog asks again.
    let first = true;
    overrideCommand("source_removal_preview", async (args) => {
      const real = await mockCall<RemovalPreview>("source_removal_preview", args);
      if (!first) return real;
      first = false;
      return { ...real, annotations: { orphaned_marks: 0, orphaned_tags: 0, orphaned_notes: 0, orphaned_evidence: 0, warnings: [] } };
    });
    const user = await openRecent();
    await user.click(removeButton(SECOND));
    const d = await dialog();
    expect(d.textContent).not.toContain("source removed");
    await user.click(within(d).getByRole("button", { name: "Remove" }));

    const again = await screen.findByRole("button", { name: "Remove and orphan them" });
    expect((await dialog()).textContent).toContain('will show as "source removed"');
    expect(callsOf("source_remove").map((c) => c.args)).toEqual([{ id: 2, confirmOrphans: false }]);
    expect(screen.queryByRole("alert")).toBeNull();
    await user.click(again);
    await waitFor(() => expect(callsOf("source_remove").map((c) => c.args)).toEqual([{ id: 2, confirmOrphans: false }, { id: 2, confirmOrphans: true }]));
  });

  it("remove_is_off_while_a_job_holds_the_writer", async () => {
    await openRecent();
    expect(removeButton(FIRST)).toBeEnabled();
    act(() => emitEvent("job-started", { kind: "load_run", label: "run-2" }));
    await waitFor(() => expect(removeButton(FIRST)).toBeDisabled());
    expect(removeButton(SECOND)).toBeDisabled();
    act(() => emitEvent("job-finished", { kind: "load_run", ok: true, message: null }));
    await waitFor(() => expect(removeButton(FIRST)).toBeEnabled());
  });

  it("the_confirm_is_off_while_a_job_holds_the_writer_and_keep_it_still_works", async () => {
    const user = await openRecent();
    await user.click(removeButton(FIRST));
    const d = await dialog();
    act(() => emitEvent("job-started", { kind: "load_run", label: "run-2" }));
    await waitFor(() => expect(within(d).getByRole("button", { name: "Remove" })).toBeDisabled());
    expect(within(d).getByText(/Another change to the case is running/)).toBeInTheDocument();
    expect(within(d).getByRole("button", { name: "Keep it" })).toBeEnabled();
    act(() => emitEvent("job-finished", { kind: "load_run", ok: true, message: null }));
    await waitFor(() => expect(within(d).getByRole("button", { name: "Remove" })).toBeEnabled());
    await user.click(within(d).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(callsOf("source_remove")).toHaveLength(1));
  });

  it("a_removed_source_is_not_offered_again_before_the_summary_drops_it", async () => {
    const user = await openRecent();
    // The summary after the removal is held: the row would still list the source.
    let release: (() => void) | null = null;
    overrideCommand("case_summary", (args) => new Promise<CaseSummary>((resolve) => {
      release = () => void mockCall<CaseSummary>("case_summary", args).then(resolve);
    }));
    await user.click(removeButton(FIRST));
    await user.click(within(await dialog()).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(screen.queryByRole("alertdialog")).toBeNull());
    expect(within(sourcesTable()).queryByRole("button", { name: `Remove ${FIRST}` })).toBeNull();
    expect(removeButton(SECOND)).toBeEnabled();
    await waitFor(() => expect(release).not.toBeNull());
    await act(async () => release!());
    await waitFor(() => expect(screen.getByText(/hosts · 1 sources ·/)).toBeInTheDocument());
    expect(within(sourcesTable()).queryByRole("button", { name: `Remove ${FIRST}` })).toBeNull();
  });

  it("an_open_tab_of_a_dataset_that_leaves_the_case_closes_without_an_error", async () => {
    const user = await openRecent();
    const caseList = () => within(screen.getByRole("complementary", { name: "Case" }));
    await user.click(caseList().getByRole("button", { name: /mock_events/ }));
    await screen.findByRole("tab", { name: /mock_events/, selected: true });
    await waitFor(() => expect(callsOf("grid_page").length).toBeGreaterThan(0));
    // A tab of another source's dataset stays open.
    await user.click(caseList().getByRole("button", { name: /evtxtriage_events/ }));
    await screen.findByRole("tab", { name: /evtxtriage_events/, selected: true });
    await user.click(screen.getByRole("tab", { name: "Overview" }));

    const pages = callsOf("grid_page").length;
    await user.click(removeButton(SECOND));
    await user.click(within(await dialog()).getByRole("button", { name: "Remove and orphan them" }));
    await waitFor(() => expect(screen.queryByRole("tab", { name: /mock_events/ })).toBeNull());
    expect(screen.getByRole("tab", { name: /evtxtriage_events/ })).toBeInTheDocument();
    expect(screen.getByRole("tab", { name: "Overview", selected: true })).toBeInTheDocument();
    // The closed tab never asked for the gone dataset's rows again, so nothing answered `not_found`.
    await act(() => new Promise((r) => setTimeout(r, 50)));
    const reread = callsOf("grid_page").slice(pages).map((c) => (c.args as { state: { relation: string } }).state.relation);
    expect(reread).not.toContain("mock_events");
    expect(screen.queryByRole("alert")).toBeNull();
    expect(JSON.parse(localStorage.getItem("oxl.tabs.v1.0123456789abcdef0123456789abcdef")!).tabs).not.toContainEqual({ relation: "mock_events" });
  });
});

describe("what the dialog and the note say", () => {
  const none = { orphaned_marks: 0, orphaned_tags: 0, orphaned_notes: 0, orphaned_evidence: 0, warnings: [] };
  const base: RemovalPreview = { source_id: 3, kind: "file", path: "/x/fw.csv", run_id: null, datasets: ["fw"], in_view: true, annotations: none };

  it("names a file or a run and what is on disk", () => {
    expect(removalText(base)).toContain("Remove the file /x/fw.csv from the case?");
    expect(removalText(base)).toContain("The file on disk is not changed.");
    const run = removalText({ ...base, kind: "run", path: "/x/run-1" });
    expect(run).toContain("Remove the run /x/run-1");
    expect(run).toContain("The run folder on disk is not changed.");
  });

  it("names a trace and its folder on disk", () => {
    const trace = removalText({ ...base, kind: "trace", path: "/x/trace/WS01-1", run_id: "WS01-1" });
    expect(trace).toContain("Remove the trace /x/trace/WS01-1 from the case?");
    expect(trace).toContain("The trace folder on disk is not changed.");
  });

  it("says a superseded run is in no view now", () => {
    expect(removalText(base)).not.toContain("superseded");
    expect(removalText({ ...base, kind: "run", in_view: false })).toContain("A later run superseded it: none of its rows is in a view now");
    const empty = removalText({ ...base, kind: "run", datasets: [], in_view: false });
    expect(empty).toContain("It feeds no dataset.");
    expect(empty).not.toContain("superseded");
  });

  it("says when the removal orphaned more than the dialog showed", () => {
    expect(removedNote("/x/fw.csv", none, none)).toBe("Removed /x/fw.csv.");
    const shown = { ...none, orphaned_marks: 3 };
    expect(removedNote("/x/fw.csv", shown, shown)).toBe('Removed /x/fw.csv; 3 annotations now show as "source removed".');
    expect(removedNote("/x/fw.csv", shown, { ...none, orphaned_marks: 5 })).toBe(
      'Removed /x/fw.csv; 5 annotations (2 added after you confirmed) now show as "source removed".',
    );
  });
});
