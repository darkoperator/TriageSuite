import { beforeEach, describe, expect, it } from "vitest";
import { groupChip, groupChips } from "../grid/chips";
import { activate, closeGone, closeTab, initialTabs, loadTabs, openDataset, openFromList, openScoped, saveTabs, type Tab } from "./tabs";

const PINNED = ["sheet:timeline", "sheet:hosts", "sheet:accounts", "sheet:iocs", "review", "processing"];
const seeded = (id: string): Tab => ({
  id, kind: "dataset", relation: "mock_events", title: "mock_events · Security",
  seed: { by: [], state: { relation: "mock_events", chips: [], search: { text: "", regex: false, case_sensitive: false, mode: "filter" }, hosts: [], sort: [], columns: null, highlight: [] } },
});

describe("tabs opened from a group", () => {
  beforeEach(() => localStorage.clear());

  it("opens once per id, and is restored in order with its seed; an invalid seed is dropped", () => {
    let s = openDataset(initialTabs(), "mock_events");
    s = openScoped(s, seeded("scoped:a"));
    s = openScoped(s, seeded("scoped:a"));
    expect(s.tabs.map((t) => t.id)).toEqual(["overview", ...PINNED, "dataset:mock_events", "scoped:a"]);
    saveTabs("c1", s, {});
    const back = loadTabs("c1", ["mock_events"]);
    expect(back.state.tabs.map((t) => t.id)).toEqual(["overview", ...PINNED, "dataset:mock_events", "scoped:a"]);
    expect(back.state.active).toBe("scoped:a");
    expect(back.state.tabs[8].seed).toEqual(seeded("scoped:a").seed);
    expect(back.state.tabs[8].title).toBe("mock_events · Security");

    // A seed that is not valid (a chip id outside the alphabet, a relation that no longer exists) is dropped, the rest kept.
    const bad = seeded("scoped:b");
    bad.seed!.state.chips = [{ id: "bad id!", label: "x", enabled: true, origin: "group", filter: { column: "a", op: "eq", value: "b", case_sensitive: true } }];
    const gone = { ...seeded("scoped:c"), relation: "nope" };
    localStorage.setItem(
      "oxl.tabs.v1.c2",
      JSON.stringify({ v: 1, active: "scoped:a", scroll: {}, tabs: [{ relation: "mock_events", id: "scoped:b", title: "t", seed: bad.seed }, { relation: gone.relation, id: "scoped:c", title: "t", seed: gone.seed }, { relation: "mock_events", id: "scoped:a", title: "t", seed: seeded("scoped:a").seed }] }),
    );
    expect(loadTabs("c2", ["mock_events"]).state.tabs.map((t) => t.id)).toEqual(["overview", ...PINNED, "scoped:a"]);
  });
});

describe("long titles and gone datasets", () => {
  beforeEach(() => localStorage.clear());

  it("a saved tab with a title over 300 characters is restored with its title cut, not dropped", () => {
    const long = { ...seeded("scoped:long"), title: `${"r".repeat(290)} · Security · 4625` };
    saveTabs("c3", openScoped(initialTabs(), long), {});
    const back = loadTabs("c3", ["mock_events"]).state.tabs.find((t) => t.id === "scoped:long");
    expect(back?.title).toHaveLength(300);
    expect(back?.title?.endsWith("…")).toBe(true);
  });

  it("closeGone closes the tabs of a dataset no longer in the case and keeps the rest", () => {
    let s = openDataset(initialTabs(), "mock_events");
    s = openScoped(s, seeded("scoped:a"));
    s = openDataset(s, "mock_hayabusa");
    expect(closeGone(s, new Set(["mock_events", "mock_hayabusa"]))).toBe(s);
    const after = closeGone(s, new Set(["mock_hayabusa"]));
    expect(after.tabs.map((t) => t.id)).toEqual(["overview", ...PINNED, "dataset:mock_hayabusa"]);
    expect(after.active).toBe("dataset:mock_hayabusa");
  });
});

describe("restoring a seed", () => {
  const withChip = (id: string, chip: unknown) => {
    const t = seeded(id);
    return { relation: "mock_events", id, title: "t", seed: { ...t.seed, state: { ...t.seed!.state, chips: [chip] } } };
  };
  const good = { id: "g1", label: "x", enabled: true, origin: "group", filter: { column: "a", op: "eq", value: "b", case_sensitive: true } };
  const leaf = (over: object) => ({ ...good, filter: { ...good.filter, ...over } });

  it("drops a seed with an unknown operator, origin or value shape, and loads the others", () => {
    const cases: [string, unknown][] = [
      ["bad-op", leaf({ op: "bogus" })],
      ["bad-origin", { ...good, origin: "bogus" }],
      ["in-not-list", leaf({ op: "in", value: "a" })],
      ["between-three", leaf({ op: "between", value: [1, 2, 3] })],
      ["empty-with-value", leaf({ op: "is_empty", value: "x" })],
      ["eq-number", leaf({ op: "eq", value: 5 })],
      ["mark-contains", leaf({ column: "_mark", op: "contains", value: "suspicious" })],
      ["mark-bogus", leaf({ column: "_mark", op: "eq", value: "bogus" })],
      ["mark-in-bogus", leaf({ column: "_mark", op: "in", value: ["none", "bogus"] })],
    ];
    localStorage.setItem(
      "oxl.tabs.v1.c3",
      JSON.stringify({
        v: 1, active: "scoped:ok", scroll: {},
        tabs: [
          ...cases.map(([id, chip]) => withChip(`scoped:${id}`, chip)),
          withChip("scoped:ok", leaf({ op: "between", value: [1, "z"] })),
          withChip("scoped:okmark", leaf({ column: "_mark", op: "eq", value: "none" })),
          withChip("scoped:okmal", leaf({ column: "_mark", op: "in", value: ["malicious", "agent_malicious"] })),
          withChip("scoped:ok2",{ ...good, id: "g2", filter: { not: leaf({ op: "is_empty", value: null }).filter } }),
        ],
      }),
    );
    const back = loadTabs("c3", ["mock_events"]);
    expect(back.state.tabs.map((t) => t.id)).toEqual(["overview", ...PINNED, "scoped:ok", "scoped:okmark", "scoped:okmal", "scoped:ok2"]);
    expect(back.state.active).toBe("scoped:ok");
  });

  it("builds the seed from validated fields only", () => {
    const t = withChip("scoped:x", leaf({}));
    (t.seed.state as Record<string, unknown>).extra = "junk";
    (t.seed as Record<string, unknown>).other = 1;
    localStorage.setItem("oxl.tabs.v1.c4", JSON.stringify({ v: 1, active: "overview", scroll: {}, tabs: [t] }));
    const seed = loadTabs("c4", ["mock_events"]).state.tabs[7].seed as unknown as Record<string, unknown>;
    expect(seed.other).toBeUndefined();
    expect((seed.state as Record<string, unknown>).extra).toBeUndefined();
  });
});

describe("group chips", () => {
  it("select exactly the group: eq on the whole key, is_empty for none, and _mark by the engine's spelling", () => {
    expect(groupChip("Channel", "Security", new Set())).toMatchObject({ origin: "group", filter: { column: "Channel", op: "eq", value: "Security", case_sensitive: true } });
    expect(groupChip("Channel", null, new Set()).filter).toMatchObject({ op: "is_empty" });
    expect(groupChip("_mark", "suspicious", new Set()).filter).toMatchObject({ column: "_mark", op: "eq", value: "suspicious" });
    expect(groupChip("_mark", null, new Set()).filter).toMatchObject({ column: "_mark", op: "eq", value: "none" });
    expect(groupChip("_mark", "malicious", new Set())).toMatchObject({ label: "Mark: Malicious: on Timeline", filter: { column: "_mark", op: "eq", value: "malicious" } });
    expect(groupChip("_mark", "agent_malicious", new Set()).label).toBe("Mark: Agent: malicious");
  });

  it("have ids of the allowed alphabet, unique even for a repeated column, and a label within the cap", () => {
    const hostile = "<img src=x onerror=alert(1)>‮" + "y".repeat(5000);
    const [a, b] = groupChips(["Channel", "Channel"], [hostile, "x"], []);
    expect(a.id).toMatch(/^[A-Za-z0-9_-]{1,64}$/);
    expect(b.id).toMatch(/^[A-Za-z0-9_-]{1,64}$/);
    expect(a.id).not.toBe(b.id);
    expect([...a.label].length).toBeLessThanOrEqual(200);
    expect(a.label).not.toContain("‮");
    const [c] = groupChips(["Channel"], ["x"], [a]);
    expect(c.id).not.toBe(a.id);
  });
});

describe("pinned sheet tabs", () => {
  beforeEach(() => localStorage.clear());

  it("tabs_restore_after_reopen", () => {
    const SHEETS = ["sheet:timeline", "sheet:hosts", "sheet:accounts", "sheet:iocs"];
    expect(initialTabs().tabs.map((t) => t.id)).toEqual(["overview", ...SHEETS, "review", "processing"]);
    let s = openDataset(initialTabs(), "mock_events");
    s = activate(s, "sheet:accounts");
    saveTabs("c5", s, { "sheet:accounts": 40 });
    // The pinned tabs are not in the saved list: they always exist; only the active one and its scroll are kept.
    const saved = JSON.parse(localStorage.getItem("oxl.tabs.v1.c5")!) as { tabs: { relation: string }[]; active: string };
    expect(saved.tabs).toEqual([{ relation: "mock_events" }]);
    expect(saved.active).toBe("sheet:accounts");
    const back = loadTabs("c5", ["mock_events"]);
    expect(back.state.tabs.map((t) => t.id)).toEqual(["overview", ...SHEETS, "review", "processing", "dataset:mock_events"]);
    expect(back.state.active).toBe("sheet:accounts");
    expect(back.scroll).toEqual({ "sheet:accounts": 40 });
    // Nothing saved: the pinned tabs are there all the same. Closing one is refused.
    expect(loadTabs("none", []).state.tabs.map((t) => t.id)).toEqual(["overview", ...SHEETS, "review", "processing"]);
    expect(closeTab(back.state, "sheet:hosts")).toBe(back.state);
    expect(closeTab(back.state, "review")).toBe(back.state);
    expect(closeTab(back.state, "processing")).toBe(back.state);
  });
});

describe("a dataset opened from the dataset list", () => {
  beforeEach(() => localStorage.clear());
  const last = (s: ReturnType<typeof initialTabs>) => s.tabs.at(-1)!;

  it("hides_routine_rows_only_in_the_relations_of_traces_that_have_the_column", () => {
    for (const name of ["trace_sessions", "trace_actions", "trace_edges", "trace_gaps"]) {
      expect(last(openFromList(initialTabs(), name, "dataset")).seed!.state.chips.map((c) => c.label)).toEqual(["Routine hidden"]);
    }
    for (const name of ["trace_sources", "evtxtriage_events"]) expect(last(openFromList(initialTabs(), name, "dataset")).seed).toBeUndefined();
    // A loose file with a trace's name has no routine rows to hide.
    expect(last(openFromList(initialTabs(), "trace_sessions", "file")).seed).toBeUndefined();
    // Opened for a row of a find, or by a saved view, it has no filter of its own.
    expect(last(openDataset(initialTabs(), "trace_sessions")).seed).toBeUndefined();
  });

  it("switches_to_the_tab_already_open_and_leaves_its_filters_alone", () => {
    const plain = openDataset(initialTabs(), "trace_sessions");
    const again = openFromList(activate(plain, "overview"), "trace_sessions", "dataset");
    expect(again.active).toBe("dataset:trace_sessions");
    expect(again.tabs).toBe(plain.tabs);
  });

  it("comes_back_with_the_case_without_the_chip_which_may_have_been_removed", () => {
    saveTabs("c9", openFromList(initialTabs(), "trace_sessions", "dataset"), {});
    const back = last(loadTabs("c9", ["trace_sessions"]).state);
    expect(back).toEqual({ id: "dataset:trace_sessions", kind: "dataset", relation: "trace_sessions" });
  });
});
