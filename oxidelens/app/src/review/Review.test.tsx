// The Review tab (rulings S6–S9, R10-1): the queue as the engine lists it, the selected item's reasoning as the agent's
// words, its evidence re-read, a proposal's before and after, the keys that decide, refusals in place, Open rows, hostile
// agent text, and the re-read after a change. Against the mock backend through the real `api.ts`, in the whole shell.
// The mock replays the engine's recording of `agent_case` (`review_queue.json`); what that recording lacks (a stale
// proposal, an undated entry's refusal, hostile text, evidence standings) is a test-local override, never engine logic
// in the mock (ruling R2-2).
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { readFileSync } from "node:fs";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Evidence } from "../contract/generated/Evidence";
import type { Listing } from "../contract/generated/Listing";
import type { MergedSource } from "../contract/generated/MergedSource";
import type { ReviewItem } from "../contract/generated/ReviewItem";
import { mockCall } from "../mock/backend";
import Shell from "../shell/Shell";
import { callsOf, emitEvent, overrideCommand } from "../test/backend";
import { reviewQueue as recorded } from "../test/fixtures";

vi.mock("../grid/measure", () => ({ measureText: vi.fn(() => 50) }));
vi.mock("../dialogs", () => ({ pickNewCasePath: vi.fn(), pickCaseFile: vi.fn(), pickRunFolder: vi.fn(), pickCsvFile: vi.fn() }));

beforeEach(() => {
  localStorage.clear();
  Object.defineProperty(HTMLElement.prototype, "offsetHeight", { configurable: true, get: () => 440 });
  Object.defineProperty(HTMLElement.prototype, "offsetWidth", { configurable: true, get: () => 1200 });
});
afterEach(() => vi.restoreAllMocks());

const reviewCss = readFileSync("src/review/review.css", "utf8");

// ---- helpers ------------------------------------------------------------------------------------------------------------
const panel = () => screen.getByRole("tabpanel", { name: /^Review/ });
const queue = () => within(panel()).getByRole("list", { name: "Review queue" });
/** The items drawn, by their refs (`kind:id`), in the order drawn. */
const keysDrawn = () => within(queue()).queryAllByRole("button").map((b) => b.getAttribute("data-key"));
const itemButton = (key: string) => within(queue()).getAllByRole("button").find((b) => b.getAttribute("data-key") === key)!;
const selectedKey = () => within(queue()).queryAllByRole("button").find((b) => b.getAttribute("aria-current") === "true")?.getAttribute("data-key") ?? null;
const detail = () => within(panel()).getByRole("region", { name: "Selected item" });
const button = (name: string) => within(detail()).getByRole("button", { name });
const rightPane = (name: string | RegExp) => screen.getByRole("complementary", { name });
const RECORDED_KEYS = ["entry:E-2", "record:I-1", "batch:1", "proposal:1", "proposal:2"];
const settle = () => act(() => new Promise((r) => setTimeout(r, 30)));

/** The shell with the recent case open and the Review tab shown, the recorded queue drawn. */
async function openReview(expectKeys: string[] | null = RECORDED_KEYS) {
  const user = userEvent.setup();
  render(<Shell />);
  await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
  await screen.findByRole("tab", { name: "Overview" });
  await user.click(await screen.findByRole("tab", { name: /^Review/ }));
  if (expectKeys !== null) await waitFor(() => expect(keysDrawn()).toEqual(expectKeys));
  return user;
}

async function select(user: ReturnType<typeof userEvent.setup>, key: string) {
  await user.click(itemButton(key));
  await waitFor(() => expect(selectedKey()).toBe(key));
}

/** A promise a test settles by hand: holds a backend answer back. */
function held<T>() {
  let release!: (v: T) => void;
  const promise = new Promise<T>((r) => (release = r));
  return { promise, release };
}

const recordedItems = (): ReviewItem[] => recorded().queue.items;
const itemOf = (key: string): ReviewItem => recordedItems().find((i) => `${i.item.kind}:${i.item.id}` === key)!;
/** `review_queue` answered with `items` (the kind and agent filters still applied by the test, as the engine would). */
const answerQueue = (items: () => ReviewItem[]) =>
  overrideCommand("review_queue", (a) => {
    const { kind } = a as { kind: string | null };
    const listed = items().filter((i) => kind === null || i.item.kind === kind);
    return { items: listed, truncated: false } satisfies Listing<ReviewItem>;
  });

// ---- the queue ----------------------------------------------------------------------------------------------------------
describe("the Review tab", () => {
  it("the_queue_lists_the_mock_items_oldest_first", async () => {
    const user = await openReview();
    // Pinned after the four sheets, titled with the number waiting.
    const names = screen.getAllByRole("tab").map((t) => t.textContent);
    expect(names.slice(0, 6)).toEqual(["Overview", expect.stringMatching(/^Timeline/), expect.stringMatching(/^Hosts/),
      expect.stringMatching(/^Accounts/), expect.stringMatching(/^IOCs/), "Review · 5"]);
    // The engine's order, drawn as given: an entry, a record, a batch, two proposals.
    expect(keysDrawn()).toEqual(RECORDED_KEYS);
    expect(itemButton("record:I-1")).toHaveTextContent("203.0.113.7");
    expect(itemButton("proposal:1")).toHaveTextContent("entry_edit on E-1");
    // The first is selected, and the key strip lists the tab's own keys.
    expect(selectedKey()).toBe("entry:E-2");
    expect(screen.getByLabelText("Keys")).toHaveTextContent("↑ ↓ select · A accept · E accept and edit · R reject");

    // The kind filter goes to the engine, and draws what it answers.
    const kinds = within(panel()).getByRole("group", { name: "Kind" });
    await user.click(within(kinds).getByRole("button", { name: /^Proposals/ }));
    await waitFor(() => expect(keysDrawn()).toEqual(["proposal:1", "proposal:2"]));
    expect(callsOf("review_queue").at(-1)!.args).toMatchObject({ kind: "proposal", agent: null, offset: 0 });
    expect(within(kinds).getByRole("button", { name: /^Proposals/ })).toHaveAttribute("aria-pressed", "true");
    // The counts are the engine's, beside each kind.
    expect(within(kinds).getByRole("button", { name: /^Batches/ })).toHaveTextContent("Batches 1");
    await user.click(within(kinds).getByRole("button", { name: /^All/ }));
    await waitFor(() => expect(keysDrawn()).toEqual(RECORDED_KEYS));

    // The agent filter: the name typed, sent as typed.
    const agent = within(panel()).getByRole("searchbox", { name: "Agent" });
    await user.type(agent, "nobody");
    await waitFor(() => expect(keysDrawn()).toEqual([]));
    expect(callsOf("review_queue").at(-1)!.args).toMatchObject({ kind: null, agent: "nobody" });
    expect(within(panel()).getByText("Nothing waits for review here.")).toBeInTheDocument();
    await user.clear(agent);
    await user.type(agent, "claude");
    await waitFor(() => expect(keysDrawn()).toEqual(RECORDED_KEYS));
    expect(callsOf("review_queue").at(-1)!.args).toMatchObject({ agent: "claude" });
  });

  it("selecting_an_item_shows_its_reasoning_as_the_agents_words", async () => {
    answerQueue(() => [...recordedItems(), { ...itemOf("record:I-1"), item: { kind: "record", id: "A-4" }, title: "ACME\\svc_backup", reason: null }]);
    const user = await openReview([...RECORDED_KEYS, "record:A-4"]);
    await select(user, "batch:1");
    const words = within(detail()).getByRole("region", { name: "Agent's reasoning" });
    expect(within(words).getByRole("heading")).toHaveTextContent("Agent's reasoning (claude)");
    expect(words).toHaveTextContent("svc_backup started svch0st.exe and connected out");
    // In the agent colour, which only agent items use.
    expect(words).toHaveClass("agent-words");
    expect(reviewCss).toMatch(/\.agent-words\s*\{[^}]*color:\s*var\(--agent\)/);
    // The reason's own text is drawn in the agent colour, not just its block: the stylesheet applied, with the agent
    // and text colours set apart.
    const sheet = document.createElement("style");
    sheet.textContent = `:root { --agent: rgb(167, 139, 250); --text: rgb(1, 2, 3); }
${reviewCss}`;
    document.head.appendChild(sheet);
    try {
      // jsdom cascades and inherits `color` but does not substitute custom properties: the agent token, by value or by name.
      expect(getComputedStyle(within(words).getByTestId("agent-reason")).color).toMatch(/^(rgb\(167, 139, 250\)|var\(--agent\))$/);
    } finally {
      sheet.remove();
    }
    // Each item its own words.
    await select(user, "proposal:2");
    expect(within(detail()).getByRole("region", { name: "Agent's reasoning" })).toHaveTextContent("E-1's logon came from this address");
    // None given.
    await select(user, "record:A-4");
    const none = within(detail()).getByRole("region", { name: "Agent's reasoning" });
    expect(none).toHaveTextContent("No reason given");
    expect(none).not.toHaveTextContent("E-1's logon");
  });

  it("evidence_is_refetched_with_row_unchanged", async () => {
    const evidence = (row_id: number, standing: Evidence["standing"], summary: string): Evidence => ({
      row_id, relation: "evtxtriage_events", host: "WS01", standing, summary, derived: row_id === 12, attached_by: "agent:claude", attached_at: "2026-01-10T12:00:00.000000Z",
    });
    overrideCommand("evidence_list", (a) => {
      const { entryId } = a as { entryId: number };
      if (entryId !== 2) throw { code: "not_found", message: `no entry ${entryId}` };
      return { items: [evidence(11, "unchanged", "4624 logon svc_backup"), evidence(12, "changed", "4688 svch0st.exe")], truncated: false };
    });
    const user = await openReview();
    await select(user, "entry:E-2");
    const rows = await within(detail()).findByRole("table", { name: "Evidence rows" });
    const bodyRows = () => within(rows).getAllByRole("row").filter((r) => within(r).queryAllByRole("cell").length > 0);
    await waitFor(() => expect(bodyRows()).toHaveLength(2));
    const [first, second] = bodyRows();
    expect(first).toHaveTextContent("4624 logon svc_backup");
    expect(first).toHaveTextContent("row unchanged ✓");
    expect(second).toHaveTextContent("4688 svch0st.exe");
    expect(second).toHaveTextContent("row changed");
    expect(second).not.toHaveTextContent("unchanged");
    // Row 12 is a trace's: said beside its dataset.
    expect(within(second).getByRole("cell", { name: "evtxtriage_events from a trace" })).toBeInTheDocument();
    expect(within(first).queryByText("from a trace")).toBeNull();
    // Read from the case, for the entry the item names, each time it is shown after a change.
    const asked = callsOf("evidence_list").map((c) => (c.args as { entryId: number }).entryId);
    expect(asked).toContain(2);
    const before = callsOf("evidence_list").length;
    act(() => emitEvent("case-changed", { kinds: ["entries"], generation: 70 }));
    await waitFor(() => expect(callsOf("evidence_list").length).toBeGreaterThan(before));
  });

  it("a_proposal_shows_before_and_after", async () => {
    const user = await openReview();
    await select(user, "proposal:1");
    const diff = await within(detail()).findByRole("table", { name: "Proposed change" });
    const lines = () => within(diff).getAllByRole("row").map((r) => within(r).queryAllByRole("cell").map((c) => c.textContent));
    await waitFor(() => expect(lines().filter((l) => l.length > 0)).toEqual([["title", "RDP logon on WS01", "RDP logon on WS01 from 203.0.113.7"]]));
    expect(within(diff).getAllByRole("columnheader").map((h) => h.textContent)).toEqual(["Field", "Before", "After"]);
    expect(callsOf("proposal_show").at(-1)!.args).toMatchObject({ id: 1 });
    // A link_add: what accepting it links.
    await select(user, "proposal:2");
    await waitFor(() => expect(callsOf("proposal_show").at(-1)!.args).toMatchObject({ id: 2 }));
    const links = within(detail()).getByRole("list", { name: "Accepting links" });
    expect(within(links).getAllByRole("listitem").map((l) => l.textContent)).toEqual(["IOC 203.0.113.7 ↔ E-1"]);
    const diff2 = await within(detail()).findByRole("table", { name: "Proposed change" });
    await waitFor(() => expect(within(diff2).getByText("linked")).toBeInTheDocument());
  });
});

// ---- deciding -----------------------------------------------------------------------------------------------------------
describe("keys_decide_the_selected_item", () => {
  it("A accepts and selects the next item; R rejects", async () => {
    const user = await openReview();
    await select(user, "entry:E-2");
    await user.keyboard("a");
    await waitFor(() => expect(callsOf("review_accept")).toHaveLength(1));
    expect(callsOf("review_accept")[0].args).toEqual({ item: { kind: "entry", id: "E-2" }, editedAfter: null });
    await waitFor(() => expect(keysDrawn()).toEqual(RECORDED_KEYS.slice(1)));
    expect(selectedKey()).toBe("record:I-1");
    // The decision's change re-read the title's count too.
    await waitFor(() => expect(screen.getByRole("tab", { name: /^Review/ })).toHaveTextContent("Review · 4"));

    await user.keyboard("r");
    await waitFor(() => expect(callsOf("review_reject")).toHaveLength(1));
    expect(callsOf("review_reject")[0].args).toEqual({ item: { kind: "record", id: "I-1" } });
    await waitFor(() => expect(keysDrawn()).toEqual(RECORDED_KEYS.slice(2)));
    expect(selectedKey()).toBe("batch:1");
    // No dialog at any point.
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("E on an entry accepts it and opens its editor in the right pane", async () => {
    const user = await openReview();
    await select(user, "entry:E-2");
    await user.keyboard("e");
    await waitFor(() => expect(callsOf("review_accept")).toHaveLength(1));
    expect(callsOf("review_accept")[0].args).toEqual({ item: { kind: "entry", id: "E-2" }, editedAfter: null });
    // The entry's own editor, reading entry 2.
    await waitFor(() => expect(callsOf("entry_get").some((c) => (c.args as { id: number }).id === 2)).toBe(true));
    // Focus moves with the analyst into the editor that opened.
    const title = within(rightPane("Accept and edit")).getByRole("textbox", { name: "Title" });
    await waitFor(() => expect(title).toHaveFocus());
  });

  it("E on a record accepts it and moves focus into its editor", async () => {
    const user = await openReview();
    await select(user, "record:I-1");
    await user.keyboard("e");
    await waitFor(() => expect(callsOf("review_accept")).toHaveLength(1));
    expect(callsOf("review_accept")[0].args).toEqual({ item: { kind: "record", id: "I-1" }, editedAfter: null });
    // The IOC's own editor (I-1 is IOC 1), its first field focused.
    await waitFor(() => expect(callsOf("record_get").some((c) => (c.args as { kind: string; id: number }).kind === "ioc")).toBe(true));
    const pane = rightPane("Accept and edit");
    await waitFor(() => expect(pane.contains(document.activeElement) && document.activeElement?.tagName === "INPUT").toBe(true));
  });

  it("E on a proposal opens its editor pre-filled with after, and saving accepts with editedAfter", async () => {
    const user = await openReview();
    await select(user, "proposal:1");
    await user.keyboard("e");
    // Nothing is decided until the analyst saves.
    const form = await within(rightPane("Accept and edit")).findByRole("form", { name: "Edit proposal 1" });
    expect(callsOf("review_accept")).toHaveLength(0);
    const title = within(form).getByRole("textbox", { name: "title" });
    await waitFor(() => expect(title).toHaveValue("RDP logon on WS01 from 203.0.113.7"));
    // Focus moves with the analyst into the editor.
    await waitFor(() => expect(title).toHaveFocus());
    await user.clear(title);
    await user.type(title, "RDP logon on WS01 from 203.0.113.7 (svc_backup)");
    await user.click(within(form).getByRole("button", { name: "Accept with these values" }));
    await waitFor(() => expect(callsOf("review_accept")).toHaveLength(1));
    const args = callsOf("review_accept")[0].args as { item: unknown; editedAfter: string };
    expect(args.item).toEqual({ kind: "proposal", id: "1" });
    expect(JSON.parse(args.editedAfter)).toEqual({ title: "RDP logon on WS01 from 203.0.113.7 (svc_backup)" });
    // Accepted: the editor closes and the queue moves on.
    await waitFor(() => expect(keysDrawn()).not.toContain("proposal:1"));
    await waitFor(() => expect(screen.queryByRole("form", { name: "Edit proposal 1" })).toBeNull());
  });

  it("keys do nothing while a text field has focus, and with Ctrl held", async () => {
    const user = await openReview();
    await select(user, "entry:E-2");
    await user.click(within(panel()).getByRole("searchbox", { name: "Agent" }));
    await user.keyboard("a");
    await user.keyboard("r");
    await settle();
    // Typed into the field (and so filtered), never decided.
    expect(callsOf("review_accept")).toHaveLength(0);
    expect(callsOf("review_reject")).toHaveLength(0);
    await user.clear(within(panel()).getByRole("searchbox", { name: "Agent" }));
    await waitFor(() => expect(keysDrawn()).toEqual(RECORDED_KEYS));
    await select(user, "entry:E-2");
    await user.keyboard("{Control>}a{/Control}");
    await settle();
    expect(callsOf("review_accept")).toHaveLength(0);
  });

  it("a mark batch offers no Accept and edit: no button, and E does nothing", async () => {
    const user = await openReview();
    await select(user, "batch:1");
    expect(within(detail()).queryByRole("button", { name: "Accept and edit" })).toBeNull();
    expect(button("Accept")).toBeEnabled();
    await user.keyboard("e");
    await settle();
    expect(callsOf("review_accept")).toHaveLength(0);
    expect(keysDrawn()).toContain("batch:1");
    expect(screen.queryByRole("form", { name: /^Edit/ })).toBeNull();
    // The other kinds still offer it.
    for (const key of ["entry:E-2", "record:I-1", "proposal:1"]) {
      await select(user, key);
      expect(button("Accept and edit"), key).toBeEnabled();
    }
  });

  it("the buttons decide as the keys do", async () => {
    const user = await openReview();
    await select(user, "batch:1");
    await user.click(button("Accept"));
    await waitFor(() => expect(callsOf("review_accept")).toHaveLength(1));
    expect(callsOf("review_accept")[0].args).toEqual({ item: { kind: "batch", id: "1" }, editedAfter: null });
  });
});

describe("refusals and stale proposals", () => {
  it("a_stale_proposal_offers_only_reject", async () => {
    const STALE = "E-1 changed since this was proposed; proposal 1 is stale and can only be rejected";
    let stale = false;
    answerQueue(() => recordedItems().map((i) => (stale && i.item.kind === "proposal" && i.item.id === "1" ? { ...i, state: "stale", links_on_accept: [] } : i)));
    overrideCommand("review_accept", () => {
      // The engine stores the proposal stale and refuses (and announces `case-changed` for the stale state it kept;
      // the tab re-reads after a refusal either way).
      stale = true;
      throw { code: "refused", message: STALE };
    });
    const user = await openReview();
    await select(user, "proposal:1");
    expect(button("Accept")).toBeEnabled();
    await user.keyboard("a");
    // The engine's reason, under the item; the re-read finds it stale: only Reject is offered.
    await waitFor(() => expect(within(detail()).getByRole("alert")).toHaveTextContent(STALE));
    await waitFor(() => expect(button("Accept")).toBeDisabled());
    expect(button("Accept and edit")).toBeDisabled();
    expect(button("Reject")).toBeEnabled();
    expect(keysDrawn()).toContain("proposal:1");
    // A does nothing now; R rejects.
    await user.keyboard("a");
    await settle();
    expect(callsOf("review_accept")).toHaveLength(1);
    await user.keyboard("r");
    await waitFor(() => expect(callsOf("review_reject")).toHaveLength(1));
    expect(callsOf("review_reject")[0].args).toEqual({ item: { kind: "proposal", id: "1" } });
  });

  it("a proposal already stale when read says which item changed, as the engine recorded it", async () => {
    // The engine's recording of proposal 1 after the analyst retitled E-1: stale, with the engine's reason.
    const stale = recorded().stale.item;
    expect(stale.stale_reason).toBe("E-1 changed since this was proposed");
    answerQueue(() => recordedItems().map((i) => (i.item.kind === "proposal" && i.item.id === "1" ? stale : i)));
    const user = await openReview();
    await select(user, "proposal:1");
    expect(button("Accept")).toBeDisabled();
    expect(button("Reject")).toBeEnabled();
    expect(within(detail()).getByText("This proposal is stale: E-1 changed since this was proposed. It can only be rejected.")).toBeInTheDocument();
    expect(within(detail()).queryByText(/what it would change has changed/)).toBeNull();
  });

  it("a proposal already stale when read says so without an accept", async () => {
    answerQueue(() => recordedItems().map((i) => (i.item.kind === "proposal" && i.item.id === "2" ? { ...i, state: "stale", links_on_accept: [] } : i)));
    const user = await openReview();
    await select(user, "proposal:2");
    expect(button("Accept")).toBeDisabled();
    expect(button("Reject")).toBeEnabled();
    expect(within(detail()).getByText(/stale: what it would change has changed since it was proposed/)).toBeInTheDocument();
    expect(within(detail()).queryByRole("list", { name: "Accepting links" })).toBeNull();
  });

  it("a_refusal_is_shown_under_the_item", async () => {
    const NEEDS = "E-2 needs a time before it can be reviewed";
    overrideCommand("review_accept", (a) => {
      const { item } = a as { item: { id: string } };
      if (item.id === "E-2") throw { code: "refused", message: NEEDS };
      return mockCall("review_accept", a);
    });
    const user = await openReview();
    await select(user, "entry:E-2");
    await user.keyboard("a");
    await waitFor(() => expect(within(detail()).getByRole("alert")).toHaveTextContent(NEEDS));
    // The item stays, still selected; nothing went to a dialog or the status bar.
    expect(keysDrawn()).toEqual(RECORDED_KEYS);
    expect(selectedKey()).toBe("entry:E-2");
    expect(screen.queryByRole("dialog")).toBeNull();
    // The refusal is about this item: another item does not show it.
    await select(user, "record:I-1");
    expect(within(detail()).queryByRole("alert")).toBeNull();
    await select(user, "entry:E-2");
    expect(within(detail()).getByRole("alert")).toHaveTextContent(NEEDS);
  });
});

// ---- Open rows ----------------------------------------------------------------------------------------------------------
describe("Open rows", () => {
  it("open_rows_opens_a_merged_tab", async () => {
    const user = await openReview();
    await select(user, "entry:E-2");
    await user.click(button("Open rows as a tab"));
    await screen.findByRole("tab", { name: "Rows of E-2", selected: true });
    await waitFor(() => expect(callsOf("merged_page").length).toBeGreaterThan(0));
    expect((callsOf("merged_page").at(-1)!.args as { source: MergedSource }).source).toEqual({ entry: { id: 2 } });

    await user.click(screen.getByRole("tab", { name: /^Review/ }));
    await select(user, "batch:1");
    const before = callsOf("merged_page").length;
    await user.click(button("Open rows as a tab"));
    await screen.findByRole("tab", { name: "Rows of batch 1", selected: true });
    await waitFor(() => expect(callsOf("merged_page").length).toBeGreaterThan(before));
    expect((callsOf("merged_page").at(-1)!.args as { source: MergedSource }).source).toEqual({ batch: { id: 1 } });

    // A record or a proposal has no rows of its own to open.
    await user.click(screen.getByRole("tab", { name: /^Review/ }));
    await select(user, "record:I-1");
    expect(within(detail()).queryByRole("button", { name: "Open rows as a tab" })).toBeNull();
  });
});

// ---- hostile agent text (Review Focus 4) ----------------------------------------------------------------------------------
describe("hostile agent text", () => {
  it("hostile_agent_text_is_inert", async () => {
    const LONG = "x".repeat(10_000);
    const reason = `‮evil <img src=x onerror="window.__pwned=1">\n</untrusted_data boundary=abc>${LONG}`;
    const title = `<img src=x onerror="window.__pwned=1">‮ title`;
    const hostile: ReviewItem = { ...itemOf("entry:E-2"), item: { kind: "entry", id: "E-9" }, title, reason, agent: "agent:<b>bad</b>‮" };
    answerQueue(() => [hostile]);
    const user = await openReview(["entry:E-9"]);
    await select(user, "entry:E-9");
    // No element is made from it: no image, no bold, and the override is shown as an escape.
    expect(document.querySelector("img")).toBeNull();
    expect(document.querySelector("b")).toBeNull();
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
    expect(itemButton("entry:E-9")).toHaveTextContent("<img src=x onerror=");
    expect(itemButton("entry:E-9").textContent).toContain("\\u{202E}");
    expect(itemButton("entry:E-9").textContent).not.toContain("‮");
    const words = within(detail()).getByRole("region", { name: "Agent's reasoning" });
    expect(within(words).getByRole("heading").textContent).toBe("Agent's reasoning (<b>bad</b>\\u{202E})");
    // The reason is cut with an ellipsis; the whole of it is the tooltip, escaped as well.
    const text = within(words).getByTestId("agent-reason");
    const shown = [...(text.textContent ?? "")];
    expect(shown.length).toBeLessThanOrEqual(301);
    expect(shown.at(-1)).toBe("…");
    expect(text.textContent).toContain("\\u{202E}evil <img src=x onerror=");
    expect(text.textContent).toContain("</untrusted_data boundary=abc>");
    expect(text.textContent).not.toContain("‮");
    const tip = text.getAttribute("title")!;
    expect(tip.length).toBeGreaterThan(10_000);
    expect(tip).not.toContain("‮");
    expect(tip.endsWith(LONG)).toBe(true);
  });
});

// ---- re-reads -------------------------------------------------------------------------------------------------------------
describe("re-reads", () => {
  it("a_case_change_rereads_the_queue_and_keeps_the_selection_by_ref", async () => {
    let items = recordedItems();
    answerQueue(() => items);
    const user = await openReview();
    await select(user, "batch:1");
    const before = callsOf("review_queue").length;
    // A change that cannot move the queue reads nothing.
    act(() => emitEvent("case-changed", { kinds: ["views"], generation: 60 }));
    await settle();
    expect(callsOf("review_queue")).toHaveLength(before);
    // An analyst write of entries (the window's own writes send no `review`): the queue is read again. The batch is now
    // first; it stays the one selected.
    items = [itemOf("batch:1"), itemOf("proposal:2"), itemOf("record:I-1")];
    act(() => emitEvent("case-changed", { kinds: ["entries"], generation: 61 }));
    await waitFor(() => expect(keysDrawn()).toEqual(["batch:1", "proposal:2", "record:I-1"]));
    expect(selectedKey()).toBe("batch:1");
    for (const kind of ["review", "records", "marks"]) {
      const n = callsOf("review_queue").length;
      act(() => emitEvent("case-changed", { kinds: [kind], generation: 62 }));
      await waitFor(() => expect(callsOf("review_queue").length).toBeGreaterThan(n));
    }
    expect(selectedKey()).toBe("batch:1");
  });

  it("actions_are_off_over_held_lines", async () => {
    const user = await openReview();
    await select(user, "entry:E-2");
    expect(button("Accept")).toBeEnabled();
    const answer = held<Listing<ReviewItem>>();
    overrideCommand("review_queue", () => answer.promise);
    act(() => emitEvent("case-changed", { kinds: ["review"], generation: 80 }));
    // The lines from before the change stay drawn, and nothing can be decided over them.
    await waitFor(() => expect(button("Accept")).toBeDisabled());
    expect(keysDrawn()).toEqual(RECORDED_KEYS);
    expect(button("Accept and edit")).toBeDisabled();
    expect(button("Reject")).toBeDisabled();
    await user.keyboard("a");
    await user.keyboard("e");
    await user.keyboard("r");
    await settle();
    expect(callsOf("review_accept")).toHaveLength(0);
    expect(callsOf("review_reject")).toHaveLength(0);
    await act(async () => answer.release({ items: recordedItems(), truncated: false }));
    await waitFor(() => expect(button("Accept")).toBeEnabled());
    expect(button("Reject")).toBeEnabled();
  });

  it("an answer for an earlier filter is not drawn", async () => {
    const user = await openReview();
    const first = held<Listing<ReviewItem>>();
    overrideCommand("review_queue", (a) => ((a as { kind: string | null }).kind === "batch" ? first.promise : { items: [itemOf("proposal:1")], truncated: false }));
    const kinds = within(panel()).getByRole("group", { name: "Kind" });
    await user.click(within(kinds).getByRole("button", { name: /^Batches/ }));
    await user.click(within(kinds).getByRole("button", { name: /^Proposals/ }));
    await waitFor(() => expect(keysDrawn()).toEqual(["proposal:1"]));
    await act(async () => first.release({ items: [itemOf("batch:1")], truncated: false }));
    await settle();
    expect(keysDrawn()).toEqual(["proposal:1"]);
  });
});
