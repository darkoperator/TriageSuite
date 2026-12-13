// The SQL tab (screen 05 without the notebook pane): editor, schema, placeholders, run bar and result. Against the mock
// backend through the real `api.ts`, with the whole shell mounted. A test that needs to hold a query back answers
// `sql_run` itself, keyed by the query id the tab sent.
import { CompletionContext } from "@codemirror/autocomplete";
import { EditorState } from "@codemirror/state";
import { EditorView } from "@codemirror/view";
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SqlCheck } from "../contract/generated/SqlCheck";
import type { SqlResult } from "../contract/generated/SqlResult";
import * as dialogs from "../dialogs";
import { HOSTILE } from "../mock/generated";
import Shell from "../shell/Shell";
import { callsOf, emitEvent, overrideCommand } from "../test/backend";
import { notebookList, schemaDescribe, sqlCheckAnswers, sqlCheckTooLong, sqlRunChannels, sqlRunRefusals, sqlRunTimes } from "../test/fixtures";
import { mockCall } from "../mock/backend";
import { displaySafe } from "../text";
import { schemaCompletion } from "./complete";

vi.mock("../grid/measure", () => ({ measureText: vi.fn(() => 50) }));
vi.mock("../dialogs", () => ({
  pickNewCasePath: vi.fn(), pickCaseFile: vi.fn(), pickRunFolder: vi.fn(), pickCsvFile: vi.fn(), pickCsvSavePath: vi.fn(),
}));

// jsdom has no layout: every element is 1200 x 440, so the result's virtualiser draws rows. Its ranges have no
// rectangles at all, which CodeMirror measures text with: they are given empty ones.
const noRect = () => ({ x: 0, y: 0, width: 0, height: 0, top: 0, left: 0, right: 0, bottom: 0, toJSON: () => ({}) }) as DOMRect;
beforeEach(() => {
  Object.defineProperty(Range.prototype, "getClientRects", {
    configurable: true,
    value: () => Object.assign([], { item: () => null }) as unknown as DOMRectList,
  });
  Object.defineProperty(Range.prototype, "getBoundingClientRect", { configurable: true, value: noRect });
  localStorage.clear();
  Object.defineProperty(HTMLElement.prototype, "offsetHeight", { configurable: true, get: () => 440 });
  Object.defineProperty(HTMLElement.prototype, "offsetWidth", { configurable: true, get: () => 1200 });
});
afterEach(() => vi.restoreAllMocks());

// ---- helpers ------------------------------------------------------------------------------------------------------------
async function openCase() {
  const user = userEvent.setup();
  render(<Shell />);
  await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
  await screen.findByRole("tab", { name: "Overview" });
  return user;
}

const panel = () => screen.getByRole("tabpanel", { name: /^SQL/ });
/** Opens a SQL tab from the top bar; the editor has focus. */
async function openSql(user: ReturnType<typeof userEvent.setup>) {
  await user.click(screen.getByRole("button", { name: "SQL" }));
  await screen.findByRole("tab", { name: "SQL", selected: true });
  // The SQL tab is a lazy chunk (CodeMirror): the file's first import of it can outlast `waitFor`'s 1 s default while
  // the rest of the suite runs beside it.
  await waitFor(() => expect(panel().querySelector(".cm-content")).toHaveFocus(), { timeout: 5000 });
}
const editor = () => EditorView.findFromDOM(panel().querySelector(".cm-editor") as HTMLElement)!;
const text = () => editor().state.doc.toString();
/** Replaces the editor's text, the cursor at its end, as typing would. */
const setText = (sql: string) =>
  act(() => {
    const v = editor();
    v.dispatch({ changes: { from: 0, to: v.state.doc.length, insert: sql }, selection: { anchor: sql.length }, userEvent: "input.type" });
  });
const ctrlEnter = () => act(() => void fireEvent.keyDown(panel().querySelector(".cm-content")!, { key: "Enter", code: "Enter", keyCode: 13, ctrlKey: true }));
const runStatus = () => within(panel()).getByRole("status", { name: "Run status" });
const resultFooter = () => within(panel()).getByRole("status", { name: "Result footer" });
const resultGrid = () => within(panel()).getByRole("grid", { name: "SQL result" });
/** The result's column names, the mark column left out. */
const headers = () => within(resultGrid()).getAllByRole("columnheader").map((h) => h.querySelector(".col-name")?.textContent).filter((t) => t !== undefined);
const dataRows = () => within(resultGrid()).queryAllByRole("row").filter((r) => r.getAttribute("data-row-index") !== null);
const settle = () => act(() => new Promise((r) => setTimeout(r, 30)));
type Held = { queryId: string; args: Record<string, unknown>; answer(r: SqlResult): void; fail(e: unknown): void };
/** `sql_run` held: each call's query id and arguments, and a way to answer it. */
function holdRuns(): Held[] {
  const runs: Held[] = [];
  overrideCommand("sql_run", (args) => {
    const a = args as Record<string, unknown>;
    return new Promise((resolve, reject) => runs.push({ queryId: a.queryId as string, args: a, answer: resolve, fail: reject }));
  });
  return runs;
}
const result = (columns: string[], rows: Array<Array<string | null>>, rowId: number | null = null): SqlResult => ({
  columns, types: columns.map((c) => (c === "_ox_row" ? "BIGINT" : "VARCHAR")), time_semantics: columns.map(() => null), rows, truncated: false,
  cells_clipped: false, row_id_column: rowId,
});

// ---- tests ----------------------------------------------------------------------------------------------------------------
describe("the SQL tab", () => {
  it("ctrl_enter_runs_and_shows_the_status", async () => {
    const user = await openCase();
    await openSql(user);
    const sql = "SELECT Channel, count(*) AS n FROM evtxtriage_events GROUP BY Channel";
    await setText(sql);
    await ctrlEnter();
    await waitFor(() => expect(callsOf("sql_run")).toHaveLength(1));
    // One page of the default limit, from the start, on the tab's own slot, with the engine's default time limit.
    expect(callsOf("sql_run")[0].args).toMatchObject({ sql, params: {}, limit: 1000, offset: 0, timeLimitSeconds: null });
    await waitFor(() => expect(runStatus()).toHaveTextContent(/^2 rows · \d+\.\d\d s · read-only connection$/));
    expect(dataRows()).toHaveLength(2);
    expect(within(resultGrid()).getByText("Security")).toBeInTheDocument();
    expect(headers()).toEqual(["Channel", "n"]);
    // The result is read-only, and says so.
    expect(resultFooter()).toHaveTextContent("sort and filter are not offered on a SQL result");
    // The limit picker asks the next run for a smaller page.
    await user.selectOptions(within(panel()).getByRole("combobox", { name: "Limit" }), "100");
    await user.click(within(panel()).getByRole("button", { name: "Run" }));
    await waitFor(() => expect(callsOf("sql_run")).toHaveLength(2));
    expect(callsOf("sql_run")[1].args).toMatchObject({ limit: 100, offset: 0 });
  });

  it("a_refused_query_shows_the_reason_under_the_editor", async () => {
    const reason = "a query may not call read_csv: it reads a file";
    overrideCommand("sql_run", () => Promise.reject({ code: "invalid", message: reason }));
    const user = await openCase();
    await openSql(user);
    await setText("SELECT * FROM read_csv('C:/x.csv')");
    await ctrlEnter();
    const refusal = await within(panel()).findByRole("alert", { name: "Run refusal" });
    expect(refusal).toHaveTextContent(reason);
    // Under the editor, in the tab: no dialog, nothing in the status bar's error area.
    expect(panel().querySelector(".sql-editor-pane")!.contains(refusal)).toBe(true);
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(runStatus()).toHaveTextContent("refused");
    expect(within(panel()).queryByRole("grid", { name: "SQL result" })).toBeNull();
  });

  it("placeholders_become_boxes_and_reach_sql_run", async () => {
    const user = await openCase();
    await openSql(user);
    await setText("SELECT * FROM evtxtriage_events WHERE _triage_host = '[host]' AND EventId = [event_id] OR _triage_host = '[host]'");
    // The names are the engine's (`sql_check`'s `params`), each once, in the order first used.
    const boxes = await within(panel()).findAllByRole("textbox", { name: /^\[/ });
    expect(boxes.map((b) => b.getAttribute("aria-label"))).toEqual(["[host]", "[event_id]"]);
    await user.type(boxes[0], "WS01");
    await user.type(boxes[1], "4624");
    await user.click(within(panel()).getByRole("button", { name: "Run" }));
    await waitFor(() => expect(callsOf("sql_run")).toHaveLength(1));
    expect(callsOf("sql_run")[0].args).toMatchObject({ params: { host: "WS01", event_id: "4624" } });
    // The values are the tab's: a change of the text that keeps a name keeps its value.
    await setText("SELECT count(*) FROM evtxtriage_events WHERE _triage_host = '[host]'");
    await waitFor(() => expect(within(panel()).getAllByRole("textbox", { name: /^\[/ })).toHaveLength(1));
    expect(within(panel()).getByRole("textbox", { name: "[host]" })).toHaveValue("WS01");
  });

  it("the_check_underlines_the_error_position", async () => {
    // DuckDB counts characters (code points); the editor counts UTF-16 units. The astral character before the error is
    // one of the first and two of the second, so reading the position as the editor's would underline the word before.
    const answer: SqlCheck = { ok: false, message: 'syntax error at or near "1"', position: 11, params: [] };
    overrideCommand("sql_check", () => answer);
    const user = await openCase();
    await openSql(user);
    await setText("-- \u{1D4B3}\nSELEC");
    // Debounced: nothing is asked while the analyst types.
    expect(callsOf("sql_check")).toHaveLength(0);
    await setText("-- \u{1D4B3}\nSELEC 1");
    await waitFor(() => expect(callsOf("sql_check")).toHaveLength(1), { timeout: 2000 });
    expect(callsOf("sql_check")[0].args).toMatchObject({ sql: "-- \u{1D4B3}\nSELEC 1" });
    // The message under the editor, and the word at the engine's position underlined.
    expect(await within(panel()).findByRole("status", { name: "Check" })).toHaveTextContent('syntax error at or near "1"');
    await waitFor(() => expect(panel().querySelector(".cm-sql-error")?.textContent).toBe("1"));
    // A text the check passes clears both.
    overrideCommand("sql_check", () => ({ ok: true, message: null, position: null, params: [] }));
    await setText("SELECT 1");
    await waitFor(() => expect(panel().querySelector(".cm-sql-error")).toBeNull(), { timeout: 2000 });
    expect(within(panel()).getByRole("status", { name: "Check" })).toHaveTextContent("");
  });

  it("schema_click_inserts_a_quoted_name", async () => {
    const user = await openCase();
    await openSql(user);
    await setText("SELECT  FROM ");
    const schema = within(panel()).getByRole("complementary", { name: "Schema" });
    // Relations with their stored row counts; the case's own tables under their own heading.
    const events = await within(schema).findByRole("button", { name: "insert evtxtriage_events" });
    expect(within(schema).getByText("case tables · read-only here")).toBeInTheDocument();
    await user.click(events);
    expect(text()).toBe('SELECT  FROM "evtxtriage_events"');
    expect(panel().querySelector(".cm-content")).toHaveFocus();
    // A column, at the cursor the analyst puts in the select list.
    act(() => editor().dispatch({ selection: { anchor: 7 } }));
    await user.click(within(schema).getByRole("button", { name: "columns of evtxtriage_events" }));
    await user.click(within(schema).getByRole("button", { name: "insert TimeCreated" }));
    expect(text()).toBe('SELECT "TimeCreated" FROM "evtxtriage_events"');
    // A case table goes in with its schema.
    await user.click(within(schema).getByRole("button", { name: "insert ox.entry" }));
    expect(text()).toBe('SELECT "TimeCreated""ox"."entry" FROM "evtxtriage_events"');
  });

  it("completion_offers_relations_and_columns", () => {
    const listing = schemaDescribe();
    const source = schemaCompletion(listing.items);
    const at = (doc: string, pos: number) => source(new CompletionContext(EditorState.create({ doc }), pos, true));
    const labels = (doc: string, pos: number) => {
      const r = at(doc, pos);
      if (r === null || r instanceof Promise) throw new Error("no completion");
      return r.options.map((o) => o.label);
    };
    const relations = listing.items.map((r) => (r.schema === "ox" ? `ox.${r.name}` : r.name));
    const eventColumns = listing.items.find((r) => r.name === "evtxtriage_events")!.columns.map((c) => c.name);
    // Nothing named in the text: the relations only.
    expect(labels("SELECT ", 7)).toEqual(relations);
    // A relation named in the text: the relations first, then that relation's columns, and no other's.
    const named = labels("SELECT  FROM evtxtriage_events", 7);
    expect(named).toEqual([...relations, ...eventColumns]);
    const petriage = listing.items.find((r) => r.name === "petriage_timeline")!.columns.map((c) => c.name);
    expect(petriage.some((c) => !eventColumns.includes(c) && named.includes(c))).toBe(false);
    // Ranked the same way: a relation never sorts below a column.
    const r = at("SELECT  FROM evtxtriage_events", 7) as unknown as { options: Array<{ boost?: number; label: string }> };
    const boost = (label: string) => r.options.find((o) => o.label === label)!.boost ?? 0;
    expect(boost("petriage_timeline")).toBeGreaterThan(boost("TimeCreated"));
  });

  it("s_marks_rows_when_the_result_keeps_the_row_id", async () => {
    // Row ids that differ from the rows' places, so marking by index would mark others; the re-read after the write
    // puts the marked row first, so a selection kept by place would move to another row.
    let reads = 0;
    overrideCommand("sql_run", () =>
      reads++ === 0
        ? result(["Channel", "_ox_row"], [["Security", "3"], ["Sysmon", "7"]], 1)
        : result(["Channel", "_ox_row"], [["Sysmon", "7"], ["Security", "3"], ["System", "9"]], 1),
    );
    const user = await openCase();
    await openSql(user);
    await setText("SELECT Channel, _ox_row FROM evtxtriage_events");
    await ctrlEnter();
    await waitFor(() => expect(dataRows()).toHaveLength(2));
    expect(resultFooter()).not.toHaveTextContent("marking needs");
    await user.click(within(dataRows()[1]).getAllByRole("gridcell")[1]);
    await user.keyboard("s");
    await waitFor(() => expect(callsOf("mark_set")).toHaveLength(1));
    expect(callsOf("mark_set")[0].args).toEqual({ rows: [7] });
    // The write changes the case: the result is read again, and the same row stays selected by its id.
    await waitFor(() => expect(dataRows()).toHaveLength(3));
    expect(dataRows()[0]).toHaveAttribute("aria-selected", "true");
    expect(dataRows()[1]).toHaveAttribute("aria-selected", "false");
    // U clears, through the same rows.
    await user.keyboard("u");
    await waitFor(() => expect(callsOf("mark_clear")).toHaveLength(1));
    expect(callsOf("mark_clear")[0].args).toEqual({ rows: [7] });
    // X flags them Malicious, as on a dataset grid; the footer and the key strip say so.
    await user.keyboard("x");
    await waitFor(() => expect(callsOf("mark_set")).toHaveLength(2));
    expect(callsOf("mark_set")[1].args).toEqual({ rows: [7], kind: "malicious" });
    expect(resultFooter()).toHaveTextContent("X, S, U and M act on the rows' _ox_row");
    expect(screen.getByLabelText("Keys")).toHaveTextContent("Ctrl+Enter run · X malicious · S suspicious");
  });

  it("marking_without_a_row_id_says_why", async () => {
    const user = await openCase();
    await openSql(user);
    await setText("SELECT Channel, count(*) AS n FROM evtxtriage_events GROUP BY Channel");
    await ctrlEnter();
    await waitFor(() => expect(dataRows()).toHaveLength(sqlRunChannels().rows.length));
    expect(resultFooter()).toHaveTextContent("marking needs _ox_row in the result");
    await user.click(within(dataRows()[0]).getAllByRole("gridcell")[1]);
    await user.keyboard("s");
    await user.keyboard("x");
    await user.keyboard("m");
    await settle();
    expect(callsOf("mark_set")).toHaveLength(0);
    expect(callsOf("rows_promote")).toHaveLength(0);
    expect(await screen.findByRole("alert")).toHaveTextContent("marking needs _ox_row in the result");
  });

  it("export_runs_as_a_job_and_cancels", async () => {
    vi.mocked(dialogs.pickCsvSavePath).mockResolvedValue("/out/query.csv");
    let finish: (e: unknown) => void = () => {};
    overrideCommand("sql_export", () => {
      emitEvent("job-started", { kind: "export", label: "query.csv" });
      return new Promise((_, reject) => {
        finish = reject;
      });
    });
    const user = await openCase();
    await openSql(user);
    await setText("SELECT * FROM evtxtriage_events WHERE _triage_host = '[host]'");
    await user.type(await within(panel()).findByRole("textbox", { name: "[host]" }), "WS01");
    await user.click(within(panel()).getByRole("button", { name: "Run" }));
    await waitFor(() => expect(dataRows().length).toBeGreaterThan(0));
    await user.click(within(panel()).getByRole("button", { name: "Export CSV" }));
    await waitFor(() => expect(callsOf("sql_export")).toHaveLength(1));
    // The query the analyst ran, with its values (ruling R-11b).
    const sent = callsOf("sql_export")[0].args as Record<string, unknown>;
    expect(sent).toMatchObject({ sql: "SELECT * FROM evtxtriage_events WHERE _triage_host = '[host]'", params: { host: "WS01" }, path: "/out/query.csv" });
    expect(await screen.findByTestId("progress")).toHaveTextContent("Exporting query.csv…");
    expect(within(panel()).getByRole("button", { name: "Export CSV" })).toBeDisabled();
    await user.click(screen.getByRole("button", { name: "Cancel export" }));
    await waitFor(() => expect(callsOf("query_cancel")).toHaveLength(1));
    expect(callsOf("query_cancel")[0].args).toEqual({ queryIds: [sent.queryId] });
    act(() => {
      emitEvent("job-finished", { kind: "export", ok: false, message: null });
      finish({ code: "interrupted", message: "the query was cancelled" });
    });
    expect(await within(panel()).findByText("Export cancelled.")).toBeInTheDocument();
    expect(screen.queryByRole("alert")).toBeNull();
    await waitFor(() => expect(within(panel()).getByRole("button", { name: "Export CSV" })).toBeEnabled());
  });

  it("a_late_result_from_an_earlier_run_is_not_drawn", async () => {
    const runs = holdRuns();
    const user = await openCase();
    await openSql(user);
    await setText("SELECT 'first' AS which");
    await ctrlEnter();
    await waitFor(() => expect(runs).toHaveLength(1));
    await setText("SELECT 'second' AS which");
    await ctrlEnter();
    await waitFor(() => expect(runs).toHaveLength(2));
    // The first run was cancelled when the second started.
    expect(callsOf("query_cancel").flatMap((c) => (c.args as { queryIds: string[] }).queryIds)).toContain(runs[0].queryId);
    act(() => runs[1].answer(result(["which"], [["second"], ["second again"], ["and a third"]])));
    await waitFor(() => expect(runStatus()).toHaveTextContent(/^3 rows/));
    // The first run's answer arrives last: it is not drawn, and the status stays the second's.
    act(() => runs[0].answer(result(["first_column"], [["first"]])));
    await settle();
    expect(within(resultGrid()).queryByText("first")).toBeNull();
    expect(headers()).toEqual(["which"]);
    expect(runStatus()).toHaveTextContent(/^3 rows/);

    // A change of the case keeps the drawn rows until the fresh answer, and drops an answer to the run it replaced.
    act(() => emitEvent("case-changed", { kinds: ["marks"], generation: 50 }));
    await waitFor(() => expect(runs).toHaveLength(3));
    expect(within(resultGrid()).getByText("second again")).toBeInTheDocument();
    act(() => runs[2].answer(result(["which"], [["fresh"]])));
    await waitFor(() => expect(within(resultGrid()).getByText("fresh")).toBeInTheDocument());
    expect(within(resultGrid()).queryByText("second again")).toBeNull();
  });

  // Final review I2: while the rows drawn are from before a change of the case, S, U, M and Export CSV (which act on the
  // case as it is now) are off; the fresh answer turns them on again. Turns red if either acts on the held rows.
  it("row_actions_and_export_are_off_while_the_rows_are_from_before_the_change", async () => {
    vi.mocked(dialogs.pickCsvSavePath).mockResolvedValue("/out/query.csv");
    const runs = holdRuns();
    const user = await openCase();
    await openSql(user);
    await setText("SELECT Channel, _ox_row FROM evtxtriage_events");
    await ctrlEnter();
    await waitFor(() => expect(runs).toHaveLength(1));
    act(() => runs[0].answer(result(["Channel", "_ox_row"], [["Security", "3"], ["Sysmon", "7"]], 1)));
    await waitFor(() => expect(dataRows()).toHaveLength(2));
    const exportButton = () => within(panel()).getByRole("button", { name: "Export CSV" });
    expect(exportButton()).toBeEnabled();
    await user.click(within(dataRows()[1]).getAllByRole("gridcell")[1]);

    act(() => emitEvent("case-changed", { kinds: ["records"], generation: 60 }));
    await waitFor(() => expect(runs).toHaveLength(2));
    expect(runStatus()).toHaveTextContent("the case changed: running again…");
    expect(within(resultGrid()).getByText("Sysmon")).toBeInTheDocument();
    expect(exportButton()).toBeDisabled();
    await user.click(within(dataRows()[1]).getAllByRole("gridcell")[1]);
    await user.keyboard("s");
    await user.keyboard("m");
    await settle();
    expect(callsOf("mark_set")).toHaveLength(0);
    expect(callsOf("rows_promote")).toHaveLength(0);
    expect(callsOf("sql_export")).toHaveLength(0);
    expect(await screen.findByRole("alert")).toHaveTextContent("the case changed: wait for the query to answer again");

    // The fresh answer, of the case as it is: S marks its rows, and the export is on again.
    act(() => runs[1].answer(result(["Channel", "_ox_row"], [["Security", "3"], ["Sysmon", "7"]], 1)));
    await waitFor(() => expect(runStatus()).toHaveTextContent(/^2 rows/));
    expect(exportButton()).toBeEnabled();
    await user.click(within(dataRows()[1]).getAllByRole("gridcell")[1]);
    await user.keyboard("s");
    await waitFor(() => expect(callsOf("mark_set")).toHaveLength(1));
    expect(callsOf("mark_set")[0].args).toEqual({ rows: [7] });
  });

  // Final review I5, ruling R-F1: the engine's recorded answer for a TIMESTAMP and the same instant as a TIMESTAMP WITH
  // TIME ZONE. The zone-unknown one is shown as typed, without Z, and says so (?tz, on its header and cells); the
  // instant is the engine's UTC text with Z. Neither is converted to the display zone. Turns red if a zone-unknown time
  // is drawn as an instant, or if the footer still says every time is UTC.
  it("a_zone_unknown_time_is_marked_and_an_instant_is_utc", async () => {
    const times = sqlRunTimes();
    expect(times.time_semantics).toEqual(["unknown", "utc"]);
    overrideCommand("sql_run", () => times);
    const user = await openCase();
    await openSql(user);
    await act(async () => {
      await mockCall("display_zone_set", { zone: "America/New_York" });
    });
    await setText("SELECT TimeCreated AS created, CAST(TimeCreated AS TIMESTAMPTZ) AS created_utc FROM evtxtriage_events");
    await ctrlEnter();
    await waitFor(() => expect(dataRows()).toHaveLength(times.rows.length));
    const [plain, instant] = times.rows[0] as [string, string];
    expect(plain.endsWith("Z")).toBe(false);
    expect(instant.endsWith("Z")).toBe(true);
    const cells = within(dataRows()[0]).getAllByRole("gridcell").map((c) => c.textContent);
    expect(cells).toContain(`${plain} ?tz`);
    expect(cells).toContain(instant);
    const created = within(resultGrid()).getAllByRole("columnheader").find((h) => h.querySelector(".col-name")?.textContent === "created")!;
    expect(created).toHaveTextContent("created ?tz");
    const utc = within(resultGrid()).getAllByRole("columnheader").find((h) => h.querySelector(".col-name")?.textContent === "created_utc")!;
    expect(utc).not.toHaveTextContent("?tz");
    expect(resultFooter()).toHaveTextContent("times are shown as typed: an instant in UTC (Z), a TIMESTAMP as written, zone unknown (?tz)");
    expect(resultFooter()).not.toHaveTextContent("times are UTC");
  });

  it("hostile_cell_text_renders_as_text", async () => {
    const rows = [[HOSTILE.html], [HOSTILE.bidi], [HOSTILE.bell], [HOSTILE.joiner], [HOSTILE.formula]];
    overrideCommand("sql_run", () => result([HOSTILE.html], rows));
    const user = await openCase();
    await openSql(user);
    await setText("SELECT 1");
    await ctrlEnter();
    await waitFor(() => expect(dataRows()).toHaveLength(rows.length));
    const grid = resultGrid();
    expect(grid.querySelector("img")).toBeNull();
    for (const [v] of rows) expect(within(grid).getAllByText(displaySafe(v)).length).toBeGreaterThan(0);
    expect(grid.textContent).not.toContain("\u202E");
    expect(grid.textContent).not.toContain("\u0007");
    // A refusal's words are text too.
    overrideCommand("sql_run", () => Promise.reject({ code: "invalid", message: HOSTILE.bidi }));
    await ctrlEnter();
    expect(await within(panel()).findByRole("alert", { name: "Run refusal" })).toHaveTextContent(displaySafe(HOSTILE.bidi));
    expect(panel().textContent).not.toContain("\u202E");
  });

  it("open_result_as_tab_opens_the_text_with_its_values", async () => {
    const user = await openCase();
    await openSql(user);
    const sql = "SELECT * FROM evtxtriage_events WHERE _triage_host = '[host]'";
    await setText(sql);
    await user.type(await within(panel()).findByRole("textbox", { name: "[host]" }), "WS01");
    await user.click(within(panel()).getByRole("button", { name: "Run" }));
    await waitFor(() => expect(dataRows().length).toBeGreaterThan(0));
    await user.click(within(panel()).getByRole("button", { name: "Open result as tab" }));
    await screen.findByRole("tab", { name: "SQL 2", selected: true });
    // A tab of its own with the text and values that were run, not run until the analyst runs it (ruling R-14c).
    expect(text()).toBe(sql);
    expect(await within(panel()).findByRole("textbox", { name: "[host]" })).toHaveValue("WS01");
    await settle();
    expect(callsOf("sql_run")).toHaveLength(1);
    await user.click(within(panel()).getByRole("button", { name: "Run" }));
    await waitFor(() => expect(callsOf("sql_run")).toHaveLength(2));
    expect(callsOf("sql_run")[1].args).toMatchObject({ sql, params: { host: "WS01" } });
    // The first tab keeps its own text.
    await user.click(screen.getByRole("tab", { name: "SQL" }));
    expect(text()).toBe(sql);
  });
});

// Review Focus 1 through the editor: each form that tries to leave the read-only path, as the engine refused it when the
// recorder ran it (`sql_run_refusals.json`), shown in the engine's words under the editor, with no dialog.
const recorded = sqlRunRefusals();
// Review Focus 1's forms only: a relation the case lacks, by name or by a starter's `-- needs:`, is no hostile form.
const refusedForms = recorded.filter((r) => r.error !== null && r.name !== "missing_relation" && r.name !== "missing_needs");

describe("the SQL tab and Review Focus 1", () => {
  it("every_form_of_review_focus_1_is_recorded", () => {
    expect(refusedForms.map((r) => r.name)).toEqual([
      "copy", "attach", "install", "load", "set", "pragma", "call", "two_statements", "read_csv", "replacement_scan",
      "quoted_file", "nextval", "current_setting", "getenv",
    ]);
  });

  it.each(refusedForms.map((r) => [r.name, r] as const))("%s_is_refused_under_the_editor", async (_, form) => {
    const user = await openCase();
    await openSql(user);
    await setText(form.sql);
    await ctrlEnter();
    const refusal = await within(panel()).findByRole("alert", { name: "Run refusal" });
    expect(refusal).toHaveTextContent(displaySafe(form.error!.message));
    expect(panel().querySelector(".sql-editor-pane")!.contains(refusal)).toBe(true);
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(runStatus()).toHaveTextContent("refused");
    expect(within(panel()).queryByRole("grid", { name: "SQL result" })).toBeNull();
    expect(form.params).toEqual([]);
    expect(callsOf("sql_run").at(-1)!.args).toMatchObject({ sql: form.sql, params: {} });
  });

  it("a_placeholder_value_that_tries_to_end_its_literal_is_bound_inert", async () => {
    const inert = recorded.find((r) => r.name === "placeholder_value")!;
    expect(inert.result).not.toBeNull();
    const user = await openCase();
    await openSql(user);
    await setText(inert.sql);
    expect(inert.params).toEqual([["host", "x'); DROP TABLE ox.entry; --"]]);
    await user.type(await within(panel()).findByRole("textbox", { name: "[host]" }), inert.params[0][1]);
    await user.click(within(panel()).getByRole("button", { name: "Run" }));
    // The value goes to the engine as typed; the engine binds it inside the literal, and the query finds nothing.
    await waitFor(() => expect(runStatus()).toHaveTextContent(/^0 rows · /));
    expect(callsOf("sql_run").at(-1)!.args).toMatchObject({ sql: inert.sql, params: { host: "x'); DROP TABLE ox.entry; --" } });
    expect(within(panel()).queryByRole("alert", { name: "Run refusal" })).toBeNull();
    expect(screen.queryByRole("dialog")).toBeNull();
  });
});

describe("the SQL tab's other paths", () => {
  it("the_boxes_are_the_engines_placeholders_not_the_texts_brackets", async () => {
    // The engine leaves out a comment's and a quoted identifier's brackets (`sql_check_answers.json`).
    const text = sqlCheckAnswers().find((c) => c.sql.startsWith("-- [ignored]"))!;
    expect(text.check.params).toEqual(["host"]);
    const user = await openCase();
    await openSql(user);
    await setText(text.sql);
    await within(panel()).findByRole("textbox", { name: "[host]" });
    expect(within(panel()).getAllByRole("textbox", { name: /^\[/ }).map((b) => b.getAttribute("aria-label"))).toEqual(["[host]"]);
  });

  it("a_text_over_the_cap_gets_no_boxes_and_says_why", async () => {
    const recorded = sqlCheckTooLong();
    const user = await openCase();
    await openSql(user);
    await setText(`SELECT [host] FROM evtxtriage_events ${"-".repeat(recorded.max)}`);
    await waitFor(() => expect(within(panel()).getByRole("status", { name: "Check" })).toHaveTextContent(recorded.check.message!), { timeout: 2000 });
    expect(within(panel()).queryAllByRole("textbox", { name: /^\[/ })).toHaveLength(0);
  });

  it("an_unrecorded_text_gets_boxes_in_the_mock", async () => {
    // No recorded check for this text: the mock's approximation names its placeholders (ruling R-15b).
    const sql = "SELECT * FROM evtxtriage_events WHERE EventId = [event_id] AND _triage_host = '[host_name]'";
    expect(sqlCheckAnswers().some((c) => c.sql === sql)).toBe(false);
    const user = await openCase();
    await openSql(user);
    await setText(sql);
    await within(panel()).findByRole("textbox", { name: "[event_id]" });
    expect(within(panel()).getAllByRole("textbox", { name: /^\[/ }).map((b) => b.getAttribute("aria-label"))).toEqual(["[event_id]", "[host_name]"]);
  });

  // Final review Minor (T17): the shipped starter query over a relation the case lacks is refused in the engine's
  // recorded words, which name that relation from the query's `-- needs:` line, with the code said once. Turns red if
  // the raw catalog error comes back, or if the code is doubled.
  it("a_starter_query_over_a_missing_relation_says_which_relation_the_case_lacks", async () => {
    const recorded = sqlRunRefusals().find((r) => r.name === "missing_needs")!;
    const starter = notebookList().find((q) => q.set === "starter" && q.title === "Deletion evidence from the journal")!;
    expect(recorded.sql).toBe(starter.sql);
    expect(starter.needs).toEqual(["mftriage_usn"]);
    const user = await openCase();
    await openSql(user);
    await setText(starter.sql);
    for (const [name, value] of recorded.params) {
      await user.type(await within(panel()).findByRole("textbox", { name: `[${name}]` }), value);
    }
    await user.click(within(panel()).getByRole("button", { name: "Run" }));
    const refusal = await within(panel()).findByRole("alert", { name: "Run refusal" });
    expect(refusal).toHaveTextContent("the case has no mftriage_usn, which this query needs (its `-- needs:` line)");
    expect(refusal.textContent).not.toContain("Catalog Error");
    expect(refusal.textContent!.match(/invalid:/g) ?? []).toHaveLength(1);
  });

  it("a_query_refused_for_a_missing_relation_runs_again_after_a_load", async () => {
    const missing = recorded.find((r) => r.name === "missing_relation")!;
    const user = await openCase();
    await openSql(user);
    await setText(missing.sql);
    await ctrlEnter();
    const refusal = await within(panel()).findByRole("alert", { name: "Run refusal" });
    expect(refusal).toHaveTextContent(displaySafe(missing.error!.message).split("\n")[0]);
    // The load brings the relation: the query is asked again, and the refusal stays until the fresh answer.
    const runs = holdRuns();
    act(() => emitEvent("case-changed", { kinds: ["sources"], generation: 60 }));
    await waitFor(() => expect(runs).toHaveLength(1));
    expect(runs[0].args).toMatchObject({ sql: missing.sql, offset: 0 });
    expect(within(panel()).getByRole("alert", { name: "Run refusal" })).toBeInTheDocument();
    act(() => runs[0].answer(result(["host"], [["WS01"]])));
    await waitFor(() => expect(within(resultGrid()).getByText("WS01")).toBeInTheDocument());
    expect(within(panel()).queryByRole("alert", { name: "Run refusal" })).toBeNull();
    expect(runStatus()).toHaveTextContent(/^1 row · /);
  });

  it("an_export_asked_in_a_case_left_behind_is_not_run", async () => {
    let pick: (p: string | null) => void = () => {};
    vi.mocked(dialogs.pickCsvSavePath).mockImplementation(() => new Promise((r) => (pick = r)));
    const user = await openCase();
    await openSql(user);
    await setText("SELECT Channel, count(*) AS n FROM evtxtriage_events GROUP BY Channel");
    await ctrlEnter();
    await waitFor(() => expect(dataRows().length).toBeGreaterThan(0));
    await user.click(within(panel()).getByRole("button", { name: "Export CSV" }));
    await waitFor(() => expect(dialogs.pickCsvSavePath).toHaveBeenCalled());
    // While the save dialog is up, the case is closed and opened again.
    await user.click(screen.getByRole("button", { name: "Close case" }));
    await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
    await screen.findByRole("tab", { name: "Overview" });
    await act(async () => pick("/out/query.csv"));
    await settle();
    expect(callsOf("sql_export")).toHaveLength(0);
    expect(screen.queryByRole("button", { name: "Cancel export" })).toBeNull();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("a_failed_cancel_of_an_old_check_is_reported", async () => {
    overrideCommand("sql_check", () => new Promise(() => {}));
    overrideCommand("query_cancel", () => Promise.reject({ code: "internal", message: "the cancel did not reach the engine" }));
    const user = await openCase();
    await openSql(user);
    await setText("SELECT 1");
    await waitFor(() => expect(callsOf("sql_check")).toHaveLength(1), { timeout: 2000 });
    // The next keystroke cancels the check still in flight; that cancel fails, and says so.
    await setText("SELECT 12");
    await waitFor(() => expect(callsOf("query_cancel")).toHaveLength(1));
    expect(await screen.findByRole("alert")).toHaveTextContent("the cancel did not reach the engine");
  });

  it("a_stale_cancel_of_an_old_check_says_nothing", async () => {
    overrideCommand("sql_check", () => new Promise(() => {}));
    overrideCommand("query_cancel", () => Promise.reject({ code: "no_case", message: "no case is open" }));
    const user = await openCase();
    await openSql(user);
    await setText("SELECT 1");
    await waitFor(() => expect(callsOf("sql_check")).toHaveLength(1), { timeout: 2000 });
    await setText("SELECT 12");
    await waitFor(() => expect(callsOf("query_cancel")).toHaveLength(1));
    await settle();
    expect(screen.queryByRole("alert")).toBeNull();
  });
});
