// The notebook pane (the right pane of screen 05): the starter set and the case's own queries, opened into the SQL tab,
// copied, renamed, edited, moved and removed, exported and imported. Against the mock backend through the real `api.ts`,
// with the whole shell mounted; the imports replay the engine's recorded answers (`notebook_import_answers.json`).
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { EditorView } from "@codemirror/view";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { NotebookQuery } from "../contract/generated/NotebookQuery";
import * as dialogs from "../dialogs";
import Shell from "../shell/Shell";
import type { SqlResult } from "../contract/generated/SqlResult";
import { mockCall } from "../mock/backend";
import { callsOf, overrideCommand } from "../test/backend";
import { notebookImportAnswers, notebookList } from "../test/fixtures";
import { displaySafe } from "../text";

vi.mock("../grid/measure", () => ({ measureText: vi.fn(() => 50) }));
vi.mock("../dialogs", () => ({
  pickNewCasePath: vi.fn(), pickCaseFile: vi.fn(), pickRunFolder: vi.fn(), pickCsvFile: vi.fn(), pickCsvSavePath: vi.fn(),
  pickNotebookSavePath: vi.fn(), pickNotebookFile: vi.fn(),
}));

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
type User = ReturnType<typeof userEvent.setup>;
async function openCase(): Promise<User> {
  const user = userEvent.setup();
  render(<Shell />);
  await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
  await screen.findByRole("tab", { name: "Overview" });
  return user;
}
const panel = () => screen.getByRole("tabpanel", { name: /^SQL/ });
/** Opens a SQL tab from the top bar and waits for its notebook pane to list the case's queries. */
async function openSql(user: User) {
  await user.click(screen.getByRole("button", { name: "SQL" }));
  await screen.findByRole("tab", { name: "SQL", selected: true });
  // The SQL tab is a lazy chunk (CodeMirror): the file's first import of it can outlast `waitFor`'s 1 s default while
  // the rest of the suite runs beside it.
  await waitFor(() => expect(panel().querySelector(".cm-content")).toHaveFocus(), { timeout: 5000 });
  await waitFor(() => expect(caseItems().length).toBeGreaterThan(0));
}
const editor = () => EditorView.findFromDOM(panel().querySelector(".cm-editor") as HTMLElement)!;
const text = () => editor().state.doc.toString();
const setText = (sql: string) =>
  act(() => {
    const v = editor();
    v.dispatch({ changes: { from: 0, to: v.state.doc.length, insert: sql }, selection: { anchor: sql.length }, userEvent: "input.type" });
  });
const pane = () => screen.getByRole("region", { name: "Notebook" });
const starterList = () => within(pane()).getByRole("list", { name: "Triage starter" });
const caseList = () => within(pane()).getByRole("list", { name: "This case" });
const starterItems = () => within(starterList()).queryAllByRole("listitem");
const caseItems = () => within(pane()).queryByRole("list", { name: "This case" }) === null ? [] : within(caseList()).queryAllByRole("listitem");
/** The button that opens a query, by its title as shown. */
const opener = (item: HTMLElement) => item.querySelector<HTMLButtonElement>("button.nb-open")!;
const titles = (items: HTMLElement[]) => items.map((li) => opener(li).textContent);
const itemTitled = (items: HTMLElement[], title: string) => items.find((li) => opener(li).textContent === displaySafe(title))!;
const ctrlEnter = () => act(() => void fireEvent.keyDown(panel().querySelector(".cm-content")!, { key: "Enter", code: "Enter", keyCode: 13, ctrlKey: true }));
const resultGrid = () => within(panel()).queryByRole("grid", { name: "SQL result" });
const settle = () => act(() => new Promise((r) => setTimeout(r, 30)));

const starters = notebookList().filter((q) => q.set === "starter");
const caseQueries = notebookList().filter((q) => q.set === "case");
const logons = caseQueries.find((q) => !q.agent)!;
const agents = caseQueries.find((q) => q.agent)!;
const imported = (file: string) => notebookImportAnswers().find((r) => r.file === file)!;

// ---- tests ----------------------------------------------------------------------------------------------------------------
describe("the notebook pane", () => {
  it("starter_and_case_sets_are_listed_with_params", async () => {
    const user = await openCase();
    await openSql(user);
    expect(within(pane()).getByText("Triage starter · shipped with the app")).toBeInTheDocument();
    expect(within(pane()).getByText("This case")).toBeInTheDocument();
    // Each set as the engine lists it, in its order.
    expect(titles(starterItems())).toEqual(starters.map((q) => q.title));
    expect(titles(caseItems())).toEqual(caseQueries.map((q) => q.title));
    // A query's placeholders, the engine's `params`, shown in the accent beside it; none for a query without any.
    const withParams = (q: NotebookQuery) => q.params.length > 0;
    const starter = starters.find(withParams)!;
    const params = itemTitled(starterItems(), starter.title).querySelector(".nb-params")!;
    expect(params).toHaveTextContent(starter.params.map((p) => `[${p}]`).join(" "));
    expect(itemTitled(caseItems(), logons.title).querySelector(".nb-params")).toHaveTextContent(logons.params.map((p) => `[${p}]`).join(" "));
    expect(itemTitled(starterItems(), starters.find((q) => !withParams(q))!.title).querySelector(".nb-params")).toBeNull();
    // A starter query offers its copy; it is the app's and is never renamed, edited, moved or removed.
    const first = starterItems()[0];
    expect(within(first).getByRole("button", { name: /^Copy to this case/ })).toBeInTheDocument();
    expect(within(first).queryByRole("button", { name: /^Rename/ })).toBeNull();
    expect(within(first).queryByRole("button", { name: /^Remove/ })).toBeNull();
  });

  it("agent_queries_say_agent", async () => {
    const user = await openCase();
    await openSql(user);
    const agent = itemTitled(caseItems(), agents.title);
    const marker = agent.querySelector(".nb-agent")!;
    expect(marker).toHaveTextContent(/^agent$/);
    expect(marker).toHaveAttribute("title", "added by agent: triage-bot");
    // Only the agent's query carries it.
    expect(caseItems().filter((li) => li.querySelector(".nb-agent") !== null)).toEqual([agent]);
    // An analyst may still rename, edit, move and remove it in the app (the engine refuses an agent's CLI edits only).
    for (const name of [/^Rename/, /^Edit/, /^Move .* up$/, /^Remove/]) expect(within(agent).getByRole("button", { name })).toBeEnabled();
  });

  it("loading_a_query_keeps_unsaved_text_in_another_tab", async () => {
    const user = await openCase();
    await openSql(user);
    // An empty tab takes the query: its text in the editor, in this tab, not run.
    await user.click(opener(itemTitled(caseItems(), logons.title)));
    expect(text()).toBe(logons.sql);
    expect(screen.getAllByRole("tab", { name: /^SQL/ })).toHaveLength(1);
    // A query loaded and not changed is not unsaved: the next one takes its place.
    await user.click(opener(itemTitled(caseItems(), agents.title)));
    expect(text()).toBe(agents.sql);
    expect(screen.getAllByRole("tab", { name: /^SQL/ })).toHaveLength(1);
    // Typed text is unsaved: the next query opens in a new SQL tab, and the typed text stays where it was.
    await setText("SELECT 42 AS typed");
    await user.click(opener(itemTitled(caseItems(), logons.title)));
    await screen.findByRole("tab", { name: "SQL 2", selected: true });
    await waitFor(() => expect(text()).toBe(logons.sql));
    await user.click(screen.getByRole("tab", { name: "SQL" }));
    await waitFor(() => expect(text()).toBe("SELECT 42 AS typed"));
    await settle();
    expect(callsOf("sql_run")).toHaveLength(0);
  });

  it("text_a_tab_opened_with_is_kept_until_it_is_the_notebooks", async () => {
    const user = await openCase();
    await openSql(user);
    // A result opened as a tab: its text came from a run, not from the notebook.
    const sql = "SELECT Channel, count(*) AS n FROM evtxtriage_events GROUP BY Channel";
    await setText(sql);
    await ctrlEnter();
    await waitFor(() => expect(resultGrid()).not.toBeNull());
    await user.click(within(panel()).getByRole("button", { name: "Open result as tab" }));
    await screen.findByRole("tab", { name: "SQL 2", selected: true });
    await waitFor(() => expect(caseItems().length).toBeGreaterThan(0));
    // The first notebook click opens a new tab; the opened text stays where it was.
    await user.click(opener(itemTitled(caseItems(), logons.title)));
    await screen.findByRole("tab", { name: "SQL 3", selected: true });
    await waitFor(() => expect(text()).toBe(logons.sql));
    // A tab whose text is a notebook query's takes the next query in place.
    await waitFor(() => expect(caseItems().length).toBeGreaterThan(0));
    await user.click(opener(itemTitled(caseItems(), agents.title)));
    expect(text()).toBe(agents.sql);
    expect(screen.getAllByRole("tab", { name: /^SQL/ })).toHaveLength(3);
    await user.click(screen.getByRole("tab", { name: "SQL 2" }));
    await waitFor(() => expect(text()).toBe(sql));
  });

  it("loading_a_query_clears_the_placeholder_values_and_the_run", async () => {
    const user = await openCase();
    // Two case queries that both name [host] (texts the engine checked: their params are its).
    const first = "SELECT * FROM evtxtriage_events WHERE _triage_host = '[host]'";
    const second = "SELECT count(*) FROM evtxtriage_events WHERE _triage_host = '[host]'";
    await act(async () => {
      await mockCall("notebook_add", { title: "Events on a host", sql: first, description: "" });
      await mockCall("notebook_add", { title: "Count on a host", sql: second, description: "" });
    });
    const rows = (sql: string): SqlResult => ({
      columns: ["q"], types: ["VARCHAR"], time_semantics: [null], rows: [[sql === first ? "first" : "second"]], truncated: false, cells_clipped: false, row_id_column: null,
    });
    overrideCommand("sql_run", (args) => Promise.resolve(rows((args as { sql: string }).sql)));
    await openSql(user);
    await user.click(opener(itemTitled(caseItems(), "Events on a host")));
    await user.type(await within(panel()).findByRole("textbox", { name: "[host]" }), "WS01");
    await user.click(within(panel()).getByRole("button", { name: "Run" }));
    await waitFor(() => expect(within(resultGrid()!).getByText("first")).toBeInTheDocument());
    expect(callsOf("sql_run")[0].args).toMatchObject({ sql: first, params: { host: "WS01" } });
    // The second loads in place: its [host] box is empty, and the first query's rows are gone.
    await user.click(opener(itemTitled(caseItems(), "Count on a host")));
    expect(text()).toBe(second);
    expect(resultGrid()).toBeNull();
    expect(await within(panel()).findByRole("textbox", { name: "[host]" })).toHaveValue("");
    await user.click(within(panel()).getByRole("button", { name: "Run" }));
    await waitFor(() => expect(callsOf("sql_run")).toHaveLength(2));
    expect(callsOf("sql_run")[1].args).toMatchObject({ sql: second, params: {} });
  });

  it("the_entry_editor_goes_back_to_the_notebook", async () => {
    overrideCommand("sql_run", () =>
      Promise.resolve({ columns: ["Channel", "_ox_row"], types: ["VARCHAR", "BIGINT"], time_semantics: [null, null], rows: [["Security", "5"]], truncated: false, cells_clipped: false, row_id_column: 1 }),
    );
    const user = await openCase();
    await openSql(user);
    await setText("SELECT Channel, _ox_row FROM evtxtriage_events");
    await ctrlEnter();
    await waitFor(() => expect(resultGrid()).not.toBeNull());
    const row = within(resultGrid()!).getAllByRole("row").find((r) => r.getAttribute("data-row-index") !== null)!;
    await user.click(within(row).getAllByRole("gridcell")[1]);
    await user.keyboard("m");
    // M shows the entry in the right pane, with the way back.
    const back = await screen.findByRole("button", { name: "Back to the notebook" });
    expect(screen.queryByRole("region", { name: "Notebook" })).toBeNull();
    await user.click(back);
    await waitFor(() => expect(caseItems().length).toBeGreaterThan(0));
    // Focus goes with the analyst: to the notebook's heading.
    expect(within(pane()).getByText("Triage starter · shipped with the app")).toHaveFocus();
  });

  // Final review Minor: the right pane's visible title and accessible name are those of what it shows. Turns red if
  // the notebook (or the entry M shows in its place) is still titled "Row detail".
  it("the_right_pane_is_named_by_what_it_shows", async () => {
    overrideCommand("sql_run", () =>
      Promise.resolve({ columns: ["Channel", "_ox_row"], types: ["VARCHAR", "BIGINT"], time_semantics: [null, null], rows: [["Security", "5"]], truncated: false, cells_clipped: false, row_id_column: 1 }),
    );
    const user = await openCase();
    const right = (name: string) => screen.getByRole("complementary", { name });
    const title = (name: string) => right(name).querySelector(".pane-head > span")?.textContent;
    expect(title("Row detail")).toBe("Row detail");
    await openSql(user);
    await waitFor(() => expect(within(right("Notebook")).getByRole("region", { name: "Notebook" })).toBeInTheDocument());
    expect(title("Notebook")).toBe("Notebook");
    expect(screen.queryByRole("complementary", { name: "Row detail" })).toBeNull();
    // M shows the entry in its place: the pane is named for the entry.
    await setText("SELECT Channel, _ox_row FROM evtxtriage_events");
    await ctrlEnter();
    await waitFor(() => expect(resultGrid()).not.toBeNull());
    const row = within(resultGrid()!).getAllByRole("row").find((r) => r.getAttribute("data-row-index") !== null)!;
    await user.click(within(row).getAllByRole("gridcell")[1]);
    await user.keyboard("m");
    await screen.findByRole("button", { name: "Back to the notebook" });
    expect(title("Timeline entry")).toBe("Timeline entry");
    // Another tab: the row detail again.
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    await waitFor(() => expect(title("Row detail")).toBe("Row detail"));
  });

  it("going_back_focuses_the_notebook_once_not_on_every_mount", async () => {
    overrideCommand("sql_run", () =>
      Promise.resolve({ columns: ["Channel", "_ox_row"], types: ["VARCHAR", "BIGINT"], time_semantics: [null, null], rows: [["Security", "5"]], truncated: false, cells_clipped: false, row_id_column: 1 }),
    );
    const user = await openCase();
    await openSql(user);
    await setText("SELECT Channel, _ox_row FROM evtxtriage_events");
    await ctrlEnter();
    await waitFor(() => expect(resultGrid()).not.toBeNull());
    const row = within(resultGrid()!).getAllByRole("row").find((r) => r.getAttribute("data-row-index") !== null)!;
    await user.click(within(row).getAllByRole("gridcell")[1]);
    await user.keyboard("m");
    await user.click(await screen.findByRole("button", { name: "Back to the notebook" }));
    await waitFor(() => expect(within(pane()).getByText("Triage starter · shipped with the app")).toHaveFocus());
    // The tab shown again mounts the notebook again: it does not take focus this time.
    await user.click(screen.getByRole("tab", { name: "Overview" }));
    await user.click(screen.getByRole("tab", { name: "SQL" }));
    await waitFor(() => expect(caseItems().length).toBeGreaterThan(0));
    await settle();
    expect(within(pane()).getByText("Triage starter · shipped with the app")).not.toHaveFocus();
  });

  it("a_result_opened_as_a_tab_is_unsaved_even_when_it_is_a_notebook_querys_text", async () => {
    const user = await openCase();
    await openSql(user);
    // The result's SQL is a listed query's text, but this tab did not load it from the notebook (ruling R-16b).
    await setText(agents.sql);
    await ctrlEnter();
    await waitFor(() => expect(resultGrid()).not.toBeNull());
    await user.click(within(panel()).getByRole("button", { name: "Open result as tab" }));
    await screen.findByRole("tab", { name: "SQL 2", selected: true });
    await waitFor(() => expect(caseItems().length).toBeGreaterThan(0));
    await user.click(opener(itemTitled(caseItems(), logons.title)));
    await screen.findByRole("tab", { name: "SQL 3", selected: true });
    await waitFor(() => expect(text()).toBe(logons.sql));
    await user.click(screen.getByRole("tab", { name: "SQL 2" }));
    await waitFor(() => expect(text()).toBe(agents.sql));
  });

  it("loading_the_same_query_again_keeps_its_boxes", async () => {
    const user = await openCase();
    await openSql(user);
    await user.click(opener(itemTitled(caseItems(), logons.title)));
    const box = `[${logons.params[0]}]`;
    expect(await within(panel()).findByRole("textbox", { name: box }, { timeout: 2000 })).toBeInTheDocument();
    // The same text loaded again is checked again: the box comes back, empty.
    await user.click(opener(itemTitled(caseItems(), logons.title)));
    expect(text()).toBe(logons.sql);
    expect(screen.getAllByRole("tab", { name: /^SQL/ })).toHaveLength(1);
    expect(await within(panel()).findByRole("textbox", { name: box }, { timeout: 2000 })).toHaveValue("");
  });

  it("copy_to_this_case_makes_an_editable_copy", async () => {
    const user = await openCase();
    await openSql(user);
    const starter = starters.find((q) => q.params.length > 0)!;
    await user.click(within(itemTitled(starterItems(), starter.title)).getByRole("button", { name: /^Copy to this case/ }));
    await waitFor(() => expect(callsOf("notebook_add")).toHaveLength(1));
    expect(callsOf("notebook_add")[0].args).toEqual({ title: starter.title, sql: starter.sql, description: starter.description });
    // The copy is the case's: listed after its queries, and renamed like any of them.
    await waitFor(() => expect(titles(caseItems())).toEqual([...caseQueries.map((q) => q.title), starter.title]));
    const copy = caseItems()[caseItems().length - 1];
    expect(opener(copy)).toHaveFocus();
    await user.click(within(copy).getByRole("button", { name: /^Rename/ }));
    const field = within(pane()).getByRole("textbox", { name: "Title" });
    await user.clear(field);
    await user.type(field, "My timeline{Enter}");
    await waitFor(() => expect(callsOf("notebook_edit")).toHaveLength(1));
    const id = Number(copy.getAttribute("data-id"));
    expect(id).not.toBeNaN();
    expect(callsOf("notebook_edit")[0].args).toEqual({ id, title: "My timeline", sql: null, description: null });
    await waitFor(() => expect(titles(caseItems())).toContain("My timeline"));
    // The starter query itself is unchanged.
    expect(titles(starterItems())).toContain(starter.title);
  });

  it("rename_move_and_remove_reach_the_engine", async () => {
    const user = await openCase();
    await openSql(user);
    // Rename, inline: Enter saves, and focus goes back to the query.
    await user.click(within(itemTitled(caseItems(), logons.title)).getByRole("button", { name: /^Rename/ }));
    const field = within(pane()).getByRole("textbox", { name: "Title" });
    expect(field).toHaveFocus();
    expect(field).toHaveValue(logons.title);
    await user.clear(field);
    await user.type(field, "Logons per host{Enter}");
    await waitFor(() => expect(callsOf("notebook_edit")).toHaveLength(1));
    expect(callsOf("notebook_edit")[0].args).toEqual({ id: logons.id, title: "Logons per host", sql: null, description: null });
    await waitFor(() => expect(titles(caseItems())).toEqual(["Logons per host", agents.title]));
    await waitFor(() => expect(opener(itemTitled(caseItems(), "Logons per host"))).toHaveFocus());

    // Alt+↓ on the focused query moves it down one; focus follows it.
    fireEvent.keyDown(opener(itemTitled(caseItems(), "Logons per host")), { key: "ArrowDown", altKey: true });
    await waitFor(() => expect(callsOf("notebook_move")).toHaveLength(1));
    expect(callsOf("notebook_move")[0].args).toEqual({ id: logons.id, position: 1 });
    await waitFor(() => expect(titles(caseItems())).toEqual([agents.title, "Logons per host"]));
    await waitFor(() => expect(opener(itemTitled(caseItems(), "Logons per host"))).toHaveFocus());
    // Alt+↑ moves it back.
    fireEvent.keyDown(opener(itemTitled(caseItems(), "Logons per host")), { key: "ArrowUp", altKey: true });
    await waitFor(() => expect(callsOf("notebook_move")).toHaveLength(2));
    expect(callsOf("notebook_move")[1].args).toEqual({ id: logons.id, position: 0 });
    await waitFor(() => expect(titles(caseItems())).toEqual(["Logons per host", agents.title]));
    await waitFor(() => expect(opener(itemTitled(caseItems(), "Logons per host"))).toHaveFocus());
    // The buttons do the same.
    await user.click(within(itemTitled(caseItems(), agents.title)).getByRole("button", { name: /^Move .* up$/ }));
    await waitFor(() => expect(callsOf("notebook_move")).toHaveLength(3));
    expect(callsOf("notebook_move")[2].args).toEqual({ id: agents.id, position: 0 });
    await waitFor(() => expect(titles(caseItems())).toEqual([agents.title, "Logons per host"]));

    // Remove asks once: Cancel removes nothing.
    await user.click(within(itemTitled(caseItems(), agents.title)).getByRole("button", { name: /^Remove/ }));
    let dialog = screen.getByRole("dialog", { name: "Remove query" });
    expect(dialog).toHaveTextContent(agents.title);
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }));
    expect(callsOf("notebook_remove")).toHaveLength(0);
    expect(screen.queryByRole("dialog")).toBeNull();
    // Confirmed, it reaches the engine; the query goes, and focus goes to the next one.
    await user.click(within(itemTitled(caseItems(), agents.title)).getByRole("button", { name: /^Remove/ }));
    dialog = screen.getByRole("dialog", { name: "Remove query" });
    await user.click(within(dialog).getByRole("button", { name: "Remove" }));
    await waitFor(() => expect(callsOf("notebook_remove")).toHaveLength(1));
    expect(callsOf("notebook_remove")[0].args).toEqual({ id: agents.id });
    await waitFor(() => expect(titles(caseItems())).toEqual(["Logons per host"]));
    await waitFor(() => expect(opener(caseItems()[0])).toHaveFocus());
  });

  it("edit_saves_the_editors_text_over_the_query_after_asking_once", async () => {
    const user = await openCase();
    await openSql(user);
    const sql = "SELECT _triage_host, count(*) FROM evtxtriage_events GROUP BY 1";
    await setText(sql);
    await user.click(within(itemTitled(caseItems(), logons.title)).getByRole("button", { name: /^Edit/ }));
    const dialog = screen.getByRole("dialog", { name: "Replace query" });
    expect(dialog).toHaveTextContent(logons.title);
    expect(callsOf("notebook_edit")).toHaveLength(0);
    await user.click(within(dialog).getByRole("button", { name: "Replace" }));
    await waitFor(() => expect(callsOf("notebook_edit")).toHaveLength(1));
    expect(callsOf("notebook_edit")[0].args).toEqual({ id: logons.id, title: null, sql, description: null });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    // The editor's text is now saved: the next query loads in this tab.
    await user.click(opener(itemTitled(caseItems(), agents.title)));
    expect(text()).toBe(agents.sql);
    expect(screen.getAllByRole("tab", { name: /^SQL/ })).toHaveLength(1);
  });

  it("an_edit_the_engine_refuses_shows_its_words_in_the_dialog", async () => {
    overrideCommand("notebook_edit", () => Promise.reject({ code: "invalid", message: "a notebook query needs its SQL" }));
    const user = await openCase();
    await openSql(user);
    await user.click(within(itemTitled(caseItems(), logons.title)).getByRole("button", { name: /^Edit/ }));
    const dialog = screen.getByRole("dialog", { name: "Replace query" });
    await user.click(within(dialog).getByRole("button", { name: "Replace" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("a notebook query needs its SQL");
  });

  it("new_saves_the_editors_text_under_a_title", async () => {
    const user = await openCase();
    await openSql(user);
    const sql = "SELECT count(*) FROM evtxtriage_events";
    await setText(sql);
    await user.click(within(pane()).getByRole("button", { name: "+ new" }));
    const field = within(pane()).getByRole("textbox", { name: "New query title" });
    expect(field).toHaveFocus();
    await user.type(field, "Event count{Enter}");
    await waitFor(() => expect(callsOf("notebook_add")).toHaveLength(1));
    expect(callsOf("notebook_add")[0].args).toEqual({ title: "Event count", sql, description: "" });
    await waitFor(() => expect(titles(caseItems())).toEqual([...caseQueries.map((q) => q.title), "Event count"]));
  });

  it("a_title_the_engine_refuses_is_shown_inline", async () => {
    overrideCommand("notebook_edit", () => Promise.reject({ code: "invalid", message: "a notebook title is 1 to 200 characters, not 0" }));
    const user = await openCase();
    await openSql(user);
    await user.click(within(itemTitled(caseItems(), logons.title)).getByRole("button", { name: /^Rename/ }));
    const field = within(pane()).getByRole("textbox", { name: "Title" });
    await user.clear(field);
    await user.type(field, "{Enter}");
    expect(await within(pane()).findByRole("alert")).toHaveTextContent("a notebook title is 1 to 200 characters, not 0");
    // The field stays, with what was typed, to try again; Escape leaves it as it was.
    expect(within(pane()).getByRole("textbox", { name: "Title" })).toHaveValue("");
    await user.keyboard("{Escape}");
    expect(within(pane()).queryByRole("textbox", { name: "Title" })).toBeNull();
    expect(titles(caseItems())).toContain(logons.title);
  });

  it("import_reports_skipped_queries", async () => {
    vi.mocked(dialogs.pickNotebookFile).mockResolvedValue("/cases/notebook.json");
    const user = await openCase();
    await openSql(user);
    const answer = imported("notebook.json");
    await user.click(within(pane()).getByRole("button", { name: "Import…" }));
    await waitFor(() => expect(callsOf("notebook_import")).toHaveLength(1));
    expect(callsOf("notebook_import")[0].args).toEqual({ path: "/cases/notebook.json" });
    const report = await within(pane()).findByRole("status", { name: "Import report" });
    expect(report).toHaveTextContent(`Imported ${answer.report!.added} queries · ${answer.report!.skipped.length} skipped`);
    // Each skipped query, by its place in the file, with the engine's reason.
    const skipped = within(report).getAllByRole("listitem");
    expect(skipped.map((li) => li.textContent)).toEqual(
      answer.report!.skipped.map((s) => `query ${s.index + 1}: ${displaySafe(s.reason)}`),
    );
    // What was added is listed after the case's own; its text is stored, never run (one of them writes).
    await waitFor(() => expect(titles(caseItems())).toEqual([...caseQueries, ...answer.added].map((q) => displaySafe(q.title))));
    expect(answer.added.map((q) => q.sql)).toContain("DELETE FROM ox.entry");
    await settle();
    expect(callsOf("sql_run")).toHaveLength(0);
  });

  it.each(["too_large.json", "unknown_format.json", "unknown_version.json", "too_many.json"])(
    "an_import_of_%s_shows_the_engines_refusal",
    async (file) => {
      vi.mocked(dialogs.pickNotebookFile).mockResolvedValue(`/cases/${file}`);
      const user = await openCase();
      await openSql(user);
      await user.click(within(pane()).getByRole("button", { name: "Import…" }));
      const refusal = await within(pane()).findByRole("alert", { name: "Notebook refusal" });
      expect(refusal).toHaveTextContent(imported(file).error!.message);
      // Refused whole: nothing is added.
      expect(titles(caseItems())).toEqual(caseQueries.map((q) => q.title));
      expect(within(pane()).queryByRole("status", { name: "Import report" })).toBeNull();
    },
  );

  it("hostile_titles_render_as_text", async () => {
    vi.mocked(dialogs.pickNotebookFile).mockResolvedValue("/cases/notebook.json");
    const user = await openCase();
    await openSql(user);
    await user.click(within(pane()).getByRole("button", { name: "Import…" }));
    await within(pane()).findByRole("status", { name: "Import report" });
    const hostile = imported("notebook.json").added.find((q) => q.title.includes("<img"))!;
    // The title is the engine's, markup and bidi override kept: shown as text, the override escaped.
    expect(hostile.title).toContain("‮");
    await waitFor(() => expect(titles(caseItems())).toContain(displaySafe(hostile.title)));
    expect(displaySafe(hostile.title)).toContain("\\u{202E}");
    // A skip reason that names markup is text too.
    expect(within(pane()).getByText(/unknown field `<img src=x onerror=alert\(2\)>`/)).toBeInTheDocument();
    expect(pane().querySelector("img")).toBeNull();
    // The same in the dialogs that name it.
    await user.click(within(itemTitled(caseItems(), hostile.title)).getByRole("button", { name: /^Remove/ }));
    const dialog = screen.getByRole("dialog", { name: "Remove query" });
    expect(dialog).toHaveTextContent(displaySafe(hostile.title));
    expect(dialog.querySelector("img")).toBeNull();
  });

  it("an_import_picked_in_a_case_left_behind_is_not_run", async () => {
    let pick: (p: string | null) => void = () => {};
    vi.mocked(dialogs.pickNotebookFile).mockImplementation(() => new Promise((r) => (pick = r)));
    const user = await openCase();
    await openSql(user);
    await user.click(within(pane()).getByRole("button", { name: "Import…" }));
    await waitFor(() => expect(dialogs.pickNotebookFile).toHaveBeenCalled());
    // While the open dialog is up, the case is closed and opened again.
    await user.click(screen.getByRole("button", { name: "Close case" }));
    await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
    await screen.findByRole("tab", { name: "Overview" });
    await act(async () => pick("/cases/notebook.json"));
    await settle();
    expect(callsOf("notebook_import")).toHaveLength(0);
  });

  it("export_writes_the_case_queries_to_the_file_picked", async () => {
    vi.mocked(dialogs.pickNotebookSavePath).mockResolvedValue("/out/notebook.json");
    const user = await openCase();
    await openSql(user);
    await user.click(within(pane()).getByRole("button", { name: "Export…" }));
    await waitFor(() => expect(callsOf("notebook_export")).toHaveLength(1));
    expect(callsOf("notebook_export")[0].args).toMatchObject({ path: "/out/notebook.json" });
    expect(await within(pane()).findByRole("status", { name: "Notebook note" })).toHaveTextContent(
      `Exported ${caseQueries.length} queries to /out/notebook.json.`,
    );
  });

  it("a_write_keeps_the_list_drawn_until_the_new_answer", async () => {
    const user = await openCase();
    await openSql(user);
    // The re-read after the rename is held: the list drawn stays until it answers.
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => (release = r));
    const { mockCall } = await import("../mock/backend");
    overrideCommand("notebook_list", async (args) => {
      await gate;
      return mockCall("notebook_list", args);
    });
    await user.click(within(itemTitled(caseItems(), logons.title)).getByRole("button", { name: /^Rename/ }));
    const field = within(pane()).getByRole("textbox", { name: "Title" });
    await user.clear(field);
    await user.type(field, "Renamed{Enter}");
    await waitFor(() => expect(callsOf("notebook_list").length).toBeGreaterThan(1));
    await settle();
    expect(titles(caseItems())).toEqual(caseQueries.map((q) => q.title));
    act(() => release());
    await waitFor(() => expect(titles(caseItems())).toEqual(["Renamed", agents.title]));
  });
});
