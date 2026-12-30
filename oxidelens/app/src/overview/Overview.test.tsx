// The Overview (screen 03): host cards, Needs attention and dataset coverage, read from the engine through the real
// `api.ts` against the mock backend; shapes come from the recorded fixtures.
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { CaseSummary } from "../contract/generated/CaseSummary";
import type { ColumnMeta } from "../contract/generated/ColumnMeta";
import type { Chip } from "../contract/generated/Chip";
import type { CheckRun } from "../contract/generated/CheckRun";
import type { Coverage } from "../contract/generated/Coverage";
import type { CoverageRow } from "../contract/generated/CoverageRow";
import type { Finding } from "../contract/generated/Finding";
import type { FindingOpen } from "../contract/generated/FindingOpen";
import type { GridState } from "../contract/generated/GridState";
import type { HostCards } from "../contract/generated/HostCards";
import * as dialogs from "../dialogs";
import { mockCall, setMockRecorded } from "../mock/backend";
import Shell from "../shell/Shell";
import { callsOf, emitEvent, overrideCommand } from "../test/backend";
import { FIXTURES, attention as attentionFixture, caseSummary as caseSummaryFixture, coverage as coverageFixture, hostCards as hostCardsFixture } from "../test/fixtures";
import { traceRelation } from "../test/traces";
import { displaySafe } from "../text";

vi.mock("../dialogs", () => ({
  pickNewCasePath: vi.fn(),
  pickCaseFile: vi.fn(),
  pickRunFolder: vi.fn(),
  pickCsvFile: vi.fn(),
  pickRecordExportPath: vi.fn(),
}));

const HOSTILE = '<img src=x onerror=alert(1)>\u202E"; DROP';

beforeEach(() => localStorage.clear());
afterEach(() => vi.restoreAllMocks());

async function openRecent() {
  const user = userEvent.setup();
  render(<Shell />);
  await user.click(await screen.findByRole("button", { name: /^\/cases\/acme\.case\.duckdb$/ }));
  await screen.findByRole("tab", { name: "Overview" });
  return user;
}

const overview = () => screen.getByRole("tabpanel", { name: "Overview" });
const attentionRegion = () => within(overview()).getByRole("region", { name: /Needs attention/ });
const coverageTable = () => within(overview()).getByRole("table", { name: "Dataset coverage" });

/** A check that ran, with these findings. */
const ran = (check: string, title: string, findings: Finding[], extra: Partial<CheckRun> = {}): CheckRun => ({
  check, title, state: { kind: "ran" }, findings, truncated: false, unchecked: [], ...extra,
});
const finding = (check: string, text: string, open: FindingOpen, severity: Finding["severity"] = "amber", host: string | null = "WS01"): Finding => ({
  check, severity, host, text, open,
});

/** A coverage row over the mock case's relations, so an opened tab reads rows the mock has. */
const row = (relation: string, extra: Partial<CoverageRow> = {}): CoverageRow => ({
  ...coverageFixture().rows[0], relation, ...extra,
});

/** The grid state the first read of the shown dataset tab asked for. */
async function firstGridState(): Promise<GridState> {
  await waitFor(() => expect(callsOf("grid_page").length + callsOf("grid_groups").length).toBeGreaterThan(0));
  const call = callsOf("grid_page")[0] ?? callsOf("grid_groups")[0];
  return (call.args as { state: GridState }).state;
}

describe("the overview", () => {
  it("the_case_opens_on_the_overview", async () => {
    await openRecent();
    expect(screen.getByRole("tab", { name: "Overview", selected: true })).toBeInTheDocument();
    const o = overview();
    expect(within(o).getByRole("heading", { name: "Overview", level: 2 })).toBeInTheDocument();
    expect(within(o).getByText(/read this before concluding anything from an absence/)).toBeInTheDocument();
    expect(within(o).getByRole("button", { name: "TZ: UTC ▾" })).toBeInTheDocument();

    // The three reads, each in the case's display zone.
    await waitFor(() => expect(within(o).getByRole("heading", { name: "WS01" })).toBeInTheDocument());
    expect(within(o).getByRole("heading", { name: "SRV01" })).toBeInTheDocument();
    for (const cmd of ["host_cards", "coverage", "attention"]) {
      expect(callsOf(cmd).length).toBeGreaterThan(0);
      expect((callsOf(cmd)[0].args as { zone: string }).zone).toBe("UTC");
    }
    // Needs attention counts its findings: the fixture's two log-clearing events and two conversion failures (and so on).
    const findings = attentionFixture().flatMap((c) => c.findings).length;
    await waitFor(() => expect(attentionRegion()).toHaveAccessibleName(`Needs attention · ${findings}`));
    expect(within(attentionRegion()).getAllByText(/Security log cleared on WS01/)).toHaveLength(2);

    // Coverage: one row per relation, a cell per host and the loose-file column.
    const table = await waitFor(() => coverageTable());
    expect(within(table).getByRole("columnheader", { name: /SRV01/ })).toBeInTheDocument();
    expect(within(table).getByRole("columnheader", { name: /loose file/ })).toBeInTheDocument();
    const evtx = within(table).getByRole("row", { name: /evtxtriage_events/ });
    expect(within(evtx).getByRole("button", { name: "Open evtxtriage_events on WS01: 8 rows" })).toBeInTheDocument();
    expect(within(evtx).getByText("2026-01-05 02:13:58.204000")).toBeInTheDocument();
    expect(within(evtx).getByText(/1 failed/)).toBeInTheDocument();
    // A host whose run did not run the tool is a dash that says so, never an empty cell.
    const hay = within(table).getByRole("row", { name: /ext_hayabusa_csv_timeline/ });
    expect(within(hay).getAllByTitle("this host's run did not run the tool").length).toBeGreaterThan(0);
    // A relation with no primary time says so and offers to type one.
    const tz = within(table).getByRole("row", { name: /retriage_timezoneinfo_system/ });
    expect(within(tz).getByText(/no typed time/)).toBeInTheDocument();
    expect(within(o).getByText(/a tool that ran and wrote nothing is listed as "none", never left out/)).toBeInTheDocument();
  });

  it("cards_show_partial_with_the_failed_tools", async () => {
    const base = hostCardsFixture();
    const cards: HostCards = {
      ...base,
      cards: [
        { ...base.cards[0], run_state: { kind: "complete" }, os: "Windows Server 2022", role: "file server", collection: "server" },
        { ...base.cards[1], run_state: { kind: "partial", failed: ["PETriage", "SrumETriage"] }, collected_at: "2026-01-04T00:00:00.000000Z", collected_at_shown: "2026-01-04 00:00:00" },
      ],
    };
    overrideCommand("host_cards", () => cards);
    const user = await openRecent();
    const srv = await within(overview()).findByRole("article", { name: "SRV01" });
    expect(within(srv).getByText("run complete")).toHaveClass("badge-ok");
    expect(within(srv).getByText(/Windows Server 2022 · server · role: file server/)).toBeInTheDocument();
    const ws = within(overview()).getByRole("article", { name: "WS01" });
    expect(within(ws).getByText("partial · 2 tools failed")).toHaveClass("badge-suspicious");
    expect(within(ws).getByText("failed: PETriage, SrumETriage")).toBeInTheDocument();
    expect(within(ws).getByText(/collected 2026-01-04 00:00:00 UTC · host zone America\/New_York/)).toBeInTheDocument();
    expect(within(ws).getByText(/4 datasets · 19 rows · run 20260104000000-dddd/)).toBeInTheDocument();
    expect(within(ws).getByRole("img", { name: "1 suspicious" })).toBeInTheDocument();
    // Absent facts say so.
    expect(within(srv).getByText(/collected: no run_manifest\.json/)).toBeInTheDocument();

    // *open datasets →* narrows the left pane's Datasets to the host and takes focus there.
    await user.click(within(srv).getByRole("button", { name: "open datasets of SRV01 →" }));
    const left = screen.getByRole("complementary", { name: "Case" });
    await waitFor(() => expect(within(left).getByRole("heading", { name: "Datasets · SRV01" })).toHaveFocus());
    expect(within(left).getByRole("button", { name: /mock_events/ })).toBeInTheDocument();
    expect(within(left).queryByRole("button", { name: /mock_hayabusa/ })).toBeNull();
    await user.click(within(left).getByRole("button", { name: "Show every host's datasets" }));
    expect(within(left).getByRole("button", { name: /mock_hayabusa/ })).toBeInTheDocument();
  });

  it("not_run_checks_are_listed_with_reasons", async () => {
    overrideCommand("attention", () => [
      ran("tool_failed", "Tools that failed", [], { unchecked: ["WS01 run 20260105000000-aaaa has no run_manifest.json", "and 3 more runs have no run_manifest.json"] }),
      { ...ran("record_gap", "Record-number gaps", []), state: { kind: "not_run", reason: "evtxtriage_events has no EventRecordId" } },
      { ...ran("channel_window", "A log that covers too short a window", []), state: { kind: "not_run", reason: "the case has no evtxtriage_events" } },
    ]);
    const user = await openRecent();
    const region = await waitFor(() => attentionRegion());
    // Nothing found is said, never left blank.
    await waitFor(() => expect(within(region).getByText(/Nothing found by the 1 check that ran/)).toBeInTheDocument());
    // The runs a check could not cover are listed under it.
    expect(within(region).getByText("Tools that failed could not cover:")).toBeInTheDocument();
    expect(within(region).getByText("WS01 run 20260105000000-aaaa has no run_manifest.json")).toBeInTheDocument();
    expect(within(region).getByText("and 3 more runs have no run_manifest.json")).toBeInTheDocument();
    // Not-run checks sit in one collapsed line, each with its reason when opened.
    const fold = within(region).getByRole("button", { name: "2 checks not run" });
    expect(fold).toHaveAttribute("aria-expanded", "false");
    expect(within(region).queryByText(/has no EventRecordId/)).toBeNull();
    await user.click(fold);
    expect(fold).toHaveAttribute("aria-expanded", "true");
    expect(within(region).getByText("Record-number gaps: not run: evtxtriage_events has no EventRecordId")).toBeInTheDocument();
    expect(within(region).getByText("A log that covers too short a window: not run: the case has no evtxtriage_events")).toBeInTheDocument();
  });

  it("a_count_opens_the_dataset_scoped_to_the_host", async () => {
    const base = coverageFixture();
    overrideCommand("coverage", () => ({ ...base, rows: [row("mock_events"), row("mock_hayabusa", { cells: [{ kind: "not_run" }, { kind: "rows", rows: 5 }] })] }));
    const user = await openRecent();
    const table = await waitFor(() => coverageTable());
    await user.click(within(table).getByRole("button", { name: "Open mock_events on WS01: 8 rows" }));
    await screen.findByRole("tab", { name: /mock_events · WS01/, selected: true });
    const state = await firstGridState();
    expect(state.relation).toBe("mock_events");
    expect(state.hosts).toEqual(["WS01"]);
    expect(state.chips).toEqual([]);
  });

  it("coverage_sorts_and_keeps_none_and_failed", async () => {
    const base = coverageFixture();
    overrideCommand("coverage", () => ({
      ...base,
      rows: [
        row("alpha", { tool: "A", cells: [{ kind: "rows", rows: 5 }, { kind: "failed" }], typed: 1 }),
        row("bravo", { tool: "B", cells: [{ kind: "none" }, { kind: "rows", rows: 900 }], typed: 3 }),
        row("charlie", { tool: "C", cells: [{ kind: "rows", rows: 40 }, { kind: "rows", rows: 2 }], typed: 2 }),
      ],
    }));
    const user = await openRecent();
    const table = await waitFor(() => coverageTable());
    const order = () => within(table).getAllByRole("row").slice(1).map((r) => r.querySelector("th")?.textContent);
    await waitFor(() => expect(order()).toEqual(["alpha", "bravo", "charlie"]));

    await user.click(within(table).getByRole("button", { name: /^WS01/ }));
    // WS01 ascending: 2, then 900; an absent cell (failed, none, not run) sorts after every count either way.
    expect(order()).toEqual(["charlie", "bravo", "alpha"]);
    expect(within(table).getByRole("columnheader", { name: /WS01/ })).toHaveAttribute("aria-sort", "ascending");
    await user.click(within(table).getByRole("button", { name: /^WS01/ }));
    expect(within(table).getByRole("columnheader", { name: /WS01/ })).toHaveAttribute("aria-sort", "descending");
    expect(order()).toEqual(["bravo", "charlie", "alpha"]);
    await user.click(within(table).getByRole("button", { name: /^Typed/ }));
    expect(order()).toEqual(["alpha", "charlie", "bravo"]);

    // Sorted, the absent cells keep what they say: failed in the danger colour, none as none.
    const alpha = within(table).getByRole("row", { name: /alpha/ });
    expect(within(alpha).getByText("failed")).toHaveClass("cov-failed");
    const bravo = within(table).getByRole("row", { name: /bravo/ });
    expect(within(bravo).getByText("none")).toHaveClass("cov-none");
  });

  it("a_relation_of_traces_says_why_it_has_no_bar", async () => {
    const base = coverageFixture();
    overrideCommand("coverage", () => ({ ...base, rows: [row("mock_events"), row("trace_sessions", { earliest_us: null, latest_us: null })] }));
    await openRecent();
    const table = await waitFor(() => coverageTable());
    const line = await waitFor(() => within(table).getByRole("rowheader", { name: "trace_sessions" }).closest("tr")!);
    expect(line).toHaveTextContent("no bar: a trace covers no log");
  });

  it("a_loose_file_with_a_trace_s_name_does_not_say_a_trace_covers_no_log", async () => {
    const base = coverageFixture();
    overrideCommand("coverage", () => ({ ...base, rows: [row("trace_sessions", { kind: "file", earliest_us: null, latest_us: null })] }));
    await openRecent();
    const table = await waitFor(() => coverageTable());
    const line = await waitFor(() => within(table).getByRole("rowheader", { name: "trace_sessions" }).closest("tr")!);
    expect(line).not.toHaveTextContent("a trace covers no log");
  });

  it("a_host_only_a_trace_names_has_its_own_badge", async () => {
    const base = hostCardsFixture();
    const cards: HostCards = {
      ...base,
      cards: [{ ...base.cards[0], run_state: { kind: "trace" }, run_id: null, collected_at: null, collected_at_shown: null }, { ...base.cards[1], run_state: { kind: "loose" }, run_id: null }],
    };
    overrideCommand("host_cards", () => cards);
    await openRecent();
    const srv = await within(overview()).findByRole("article", { name: "SRV01" });
    expect(within(srv).getByText("trace")).toHaveClass("badge");
    expect(within(srv).queryByText("loose files")).toBeNull();
    // That it has no manifest is no fault of a run: there is none.
    expect(srv).toHaveTextContent("known from a trace, no run of it is loaded");
    expect(srv).not.toHaveTextContent("run_manifest.json");
    expect(within(within(overview()).getByRole("article", { name: "WS01" })).getByText("loose files")).toBeInTheDocument();
  });

  it("a_cut_coverage_says_so_and_does_not_sort_the_part_shown", async () => {
    const base = coverageFixture();
    overrideCommand("coverage", () => ({ ...base, relations_total: 1500, relations_truncated: true, hosts_total: 1200, hosts_truncated: true }));
    await openRecent();
    const o = overview();
    await waitFor(() => expect(within(o).getByText(/4 of 1,500 datasets shown/)).toBeInTheDocument());
    expect(within(o).getByText(/2 of 1,200 hosts shown/)).toBeInTheDocument();
    expect(within(coverageTable()).queryByRole("button", { name: /^Typed/ })).toBeNull();
  });

  it("a_late_attention_answer_from_the_previous_case_is_not_drawn", async () => {
    let held: ((v: CheckRun[]) => void) | null = null;
    let n = 0;
    overrideCommand("attention", () => {
      n++;
      if (n === 1) return new Promise<CheckRun[]>((resolve) => (held = resolve));
      return [ran("log_cleared", "Event logs cleared", [])];
    });
    const user = await openRecent();
    await waitFor(() => expect(held).not.toBeNull());
    expect(within(overview()).getByText("checking…")).toBeInTheDocument();

    vi.mocked(dialogs.pickCaseFile).mockResolvedValue("/cases/second.duckdb");
    await user.click(screen.getByRole("button", { name: "Close case" }));
    const second: CaseSummary = { ...caseSummaryFixture(), case_id: "fedcba9876543210fedcba9876543210", name: "second-case" };
    overrideCommand("case_open", () => second);
    await user.click(await screen.findByRole("button", { name: "Open case…" }));
    await screen.findByRole("tab", { name: "Overview" });
    await waitFor(() => expect(within(attentionRegion()).getByText(/Nothing found by the 1 check that ran/)).toBeInTheDocument());

    const late = ran("log_cleared", "Event logs cleared", [finding("log_cleared", "FIRST CASE late finding", { kind: "conversion_failures", relation: "x", column: "y" }, "red")]);
    await act(async () => held!([late]));
    expect(screen.queryByText("FIRST CASE late finding")).toBeNull();
    expect(within(attentionRegion()).getByText(/Nothing found by the 1 check that ran/)).toBeInTheDocument();
  });

  it("a_late_answer_for_the_previous_display_zone_is_not_drawn", async () => {
    // The case switch above unmounts the Overview; a zone change does not, so this holds an answer inside one mount.
    await openRecent();
    await waitFor(() => expect(within(overview()).getAllByText(/Security log cleared on WS01/)).toHaveLength(2));
    let held: ((v: CheckRun[]) => void) | null = null;
    overrideCommand("attention", (args) => {
      if ((args as { zone: string }).zone === "UTC") return new Promise<CheckRun[]>((resolve) => (held = resolve));
      return [ran("log_cleared", "Event logs cleared", [finding("log_cleared", "Madrid finding", { kind: "conversion_failures", relation: "x", column: "y" })])];
    });
    // A source change re-reads in UTC (held), then the zone changes before that answer comes.
    act(() => emitEvent("case-changed", { kinds: ["sources"], generation: 90 }));
    await waitFor(() => expect(held).not.toBeNull());
    overrideCommand("case_summary", () => ({ ...caseSummaryFixture(), display_zone: "Europe/Madrid" }));
    act(() => emitEvent("case-changed", { kinds: ["settings"], generation: 91 }));
    await waitFor(() => expect(within(overview()).getByText("Madrid finding")).toBeInTheDocument());
    const utc = ran("log_cleared", "Event logs cleared", [finding("log_cleared", "UTC late finding", { kind: "conversion_failures", relation: "x", column: "y" })]);
    await act(async () => held!([utc]));
    expect(screen.queryByText("UTC late finding")).toBeNull();
    expect(within(overview()).getByText("Madrid finding")).toBeInTheDocument();
  });

  it("hostile_finding_text_renders_as_text", async () => {
    const hostileOpen: FindingOpen = { kind: "inventory", source_id: 1, detail_json: `{"x":"${HOSTILE}"}` };
    overrideCommand("attention", () => [ran("inventory_notes", HOSTILE, [finding("inventory_notes", HOSTILE, hostileOpen, "amber", HOSTILE)], { unchecked: [HOSTILE] })]);
    const cards = hostCardsFixture();
    overrideCommand("host_cards", () => ({ ...cards, cards: [{ ...cards.cards[0], host: HOSTILE, os: HOSTILE, role: HOSTILE, host_zone: HOSTILE, run_state: { kind: "partial", failed: [HOSTILE] } }] }));
    const cov = coverageFixture();
    overrideCommand("coverage", () => ({ ...cov, hosts: [HOSTILE, "WS01"], rows: [row(HOSTILE, { tool: HOSTILE, earliest_shown: HOSTILE })] }));
    const user = await openRecent();
    await waitFor(() => expect(within(attentionRegion()).getAllByText(displaySafe(HOSTILE), { exact: false }).length).toBeGreaterThan(0));
    await waitFor(() => expect(within(coverageTable()).getAllByText(displaySafe(HOSTILE), { exact: false }).length).toBeGreaterThan(0));
    await user.click(within(attentionRegion()).getByRole("button", { name: /note →/ }));
    const dialog = await screen.findByRole("dialog");
    expect(dialog.textContent).toContain(displaySafe(HOSTILE));

    expect(document.querySelector("img")).toBeNull();
    expect(document.body.innerHTML).not.toContain("<img");
    expect(document.body.textContent).toContain("\\u{202E}");
    expect(document.body.textContent).not.toContain("\u202E");
  });

  it("a_refresh_keeps_the_overview_drawn", async () => {
    await openRecent();
    const o = overview();
    await waitFor(() => expect(within(o).getAllByText(/Security log cleared on WS01/)).toHaveLength(2));
    await waitFor(() => expect(within(o).getByRole("article", { name: "WS01" })).toBeInTheDocument());
    await waitFor(() => expect(within(coverageTable()).getByRole("row", { name: /evtxtriage_events/ })).toBeInTheDocument());

    const release: (() => void)[] = [];
    const hold = <T,>(value: T) => () => new Promise<T>((resolve) => release.push(() => resolve(value)));
    const cards = hostCardsFixture();
    const cov = coverageFixture();
    overrideCommand("host_cards", hold<HostCards>({ ...cards, cards: [{ ...cards.cards[1], host: "WS02" }] }));
    overrideCommand("coverage", hold<Coverage>({ ...cov, rows: [row("after_the_load")] }));
    overrideCommand("attention", hold<CheckRun[]>([ran("log_cleared", "Event logs cleared", [finding("log_cleared", "A new finding", { kind: "conversion_failures", relation: "x", column: "y" })])]));
    const before = { cards: callsOf("host_cards").length, cov: callsOf("coverage").length, att: callsOf("attention").length };
    act(() => emitEvent("case-changed", { kinds: ["sources"], generation: 70 }));
    await waitFor(() => expect(release).toHaveLength(3));
    expect(callsOf("host_cards").length).toBe(before.cards + 1);
    expect(callsOf("coverage").length).toBe(before.cov + 1);
    expect(callsOf("attention").length).toBe(before.att + 1);

    // While the new answers are on their way, what was drawn stays.
    expect(within(o).getAllByText(/Security log cleared on WS01/)).toHaveLength(2);
    expect(within(o).getByRole("article", { name: "WS01" })).toBeInTheDocument();
    expect(within(coverageTable()).getByRole("row", { name: /evtxtriage_events/ })).toBeInTheDocument();
    expect(within(o).queryByText("checking…")).toBeNull();

    await act(async () => release.forEach((r) => r()));
    await waitFor(() => expect(within(o).getByText("A new finding")).toBeInTheDocument());
    expect(within(o).getByRole("article", { name: "WS02" })).toBeInTheDocument();
    expect(within(coverageTable()).getByRole("row", { name: /after_the_load/ })).toBeInTheDocument();

    // A mark moves only the cards' counts: coverage and the checks are not read again.
    const after = { cov: callsOf("coverage").length, att: callsOf("attention").length, cards: callsOf("host_cards").length };
    act(() => emitEvent("case-changed", { kinds: ["marks"], generation: 71 }));
    await waitFor(() => expect(callsOf("host_cards").length).toBe(after.cards + 1));
    expect(callsOf("coverage").length).toBe(after.cov);
    expect(callsOf("attention").length).toBe(after.att);
  });
});

describe("the default dev:mock answers", () => {
  // No command is overridden: the recorded Overview names the recorded case's relations, which the mock serves too.
  const rowsShown = async () => {
    await waitFor(() => expect(screen.getByTestId("grid-status").textContent).toMatch(/\d+ of \d+ rows/));
    return screen.getByTestId("grid-status").textContent!.match(/(\d+) of (\d+) rows/)!.slice(1).map(Number);
  };

  it("a_default_finding_link_opens_a_tab_the_mock_fills", async () => {
    const user = await openRecent();
    const links = await within(overview()).findAllByRole("button", { name: /^open rows → Security log cleared on WS01/ });
    await user.click(links[0]);
    await screen.findByRole("tab", { name: /evtxtriage_events · WS01/, selected: true });
    const [shown, total] = await rowsShown();
    expect(total).toBe(11);
    expect(shown).toBeGreaterThan(0);
    expect(callsOf("grid_page").every((c) => (c.args as { state: GridState }).state.relation === "evtxtriage_events")).toBe(true);
  });

  it("a_default_coverage_count_opens_a_tab_the_mock_fills", async () => {
    const user = await openRecent();
    await user.click(await within(overview()).findByRole("button", { name: "Open evtxtriage_events on WS01: 8 rows" }));
    await screen.findByRole("tab", { name: /evtxtriage_events · WS01/, selected: true });
    expect(await rowsShown()).toEqual([8, 11]);
  });

  it("a_default_conversion_failure_finding_opens_the_rows_that_failed", async () => {
    const user = await openRecent();
    await user.click(await within(overview()).findByRole("button", { name: "show rows → evtxtriage_events.TimeCreated: 1 value failed to convert" }));
    await screen.findByRole("tab", { name: /evtxtriage_events · TimeCreated did not convert/, selected: true });
    expect(await rowsShown()).toEqual([1, 11]);
  });

  // Final review Minor (T12): every link the recorded Overview draws opens a tab the served mock fills: each coverage
  // count with exactly its rows, and each conversion-failure finding with the rows that failed. Turns red if a recorded
  // link names a relation (or a host) the mock does not serve, or opens an empty tab.
  it("every_recorded_coverage_count_and_failure_finding_opens_a_tab_the_mock_fills", async () => {
    const cov = coverageFixture();
    const user = await openRecent();
    for (const row of cov.rows) {
      for (const [i, cell] of row.cells.entries()) {
        if (cell.kind !== "rows") continue;
        const host = cov.hosts[i];
        await user.click(await within(overview()).findByRole("button", { name: `Open ${row.relation} on ${host}: ${cell.rows} rows` }));
        await screen.findByRole("tab", { name: new RegExp(`${row.relation} · ${host}`), selected: true });
        const [shown] = await rowsShown();
        expect(shown, `${row.relation} on ${host}`).toBe(cell.rows);
        await user.click(screen.getByRole("tab", { name: "Overview" }));
      }
    }
    for (const f of attentionFixture().flatMap((c) => c.findings)) {
      if (f.open.kind !== "conversion_failures") continue;
      await user.click(await within(overview()).findByRole("button", { name: `show rows → ${f.text}` }));
      await screen.findByRole("tab", { name: new RegExp(`${f.open.relation} · ${f.open.column} did not convert`), selected: true });
      const [shown] = await rowsShown();
      expect(shown, f.text).toBeGreaterThan(0);
      await user.click(screen.getByRole("tab", { name: "Overview" }));
    }
  });

  it("the_default_picker_reads_the_relation_it_names", async () => {
    const user = await openRecent();
    await user.click(await within(overview()).findByRole("button", { name: "pick a primary time for retriage_timezoneinfo_system" }));
    const dialog = await screen.findByRole("dialog", { name: "Primary time: retriage_timezoneinfo_system" });
    expect(await within(dialog).findByRole("combobox", { name: "Column" })).toBeInTheDocument();
    expect(within(dialog).queryByRole("alert")).toBeNull();
  });
});

describe("each_finding_opens_what_it_names", () => {
  const datasetOpen = (extra: Partial<Extract<FindingOpen, { kind: "dataset" }>> = {}): FindingOpen => ({
    kind: "dataset", relation: "mock_events", host: "WS01", chips: [], group_by: [], date_range: null, date_range_shown: null, ...extra,
  });
  const only = (f: Finding) => overrideCommand("attention", () => [ran(f.check, "A check", [f])]);

  it("dataset: a tab scoped to the host with the finding's chips", async () => {
    const chips = attentionFixture()[0].findings[0].open;
    if (chips.kind !== "dataset") throw new Error("the fixture's first finding opens a dataset");
    only(finding("log_cleared", "Security log cleared", datasetOpen({ chips: chips.chips }), "red"));
    const user = await openRecent();
    await user.click(await within(overview()).findByRole("button", { name: "open rows → Security log cleared" }));
    await screen.findByRole("tab", { name: /mock_events · WS01/, selected: true });
    const state = await firstGridState();
    expect(state.hosts).toEqual(["WS01"]);
    expect(state.chips.map((c) => c.label)).toEqual(["Channel = Security", "EventId = 1102"]);
  });

  it("dataset: a trace's gaps with the trace's chip alone, none for routine rows", async () => {
    const gaps = traceRelation("trace_gaps");
    const trace = gaps.rows[0][0];
    gaps.columns.push({ ...gaps.columns[gaps.columns.length - 1], name: "trace" });
    gaps.rows.forEach((r) => r.push(trace));
    setMockRecorded([...FIXTURES.overview_relations(), gaps]);
    const chip: Chip = {
      id: "attention-trace", label: `trace = ${trace}`, enabled: true, origin: "cell",
      filter: { column: "trace", op: "eq", value: trace, case_sensitive: true },
    };
    only(finding("trace_gaps", "Trace of WS01: 3 gaps", datasetOpen({ relation: "trace_gaps", chips: [chip] })));
    const user = await openRecent();
    await user.click(await within(overview()).findByRole("button", { name: "open rows → Trace of WS01: 3 gaps" }));
    await screen.findByRole("tab", { name: /trace_gaps · WS01/, selected: true });
    const state = await firstGridState();
    expect([state.relation, state.hosts, state.chips]).toEqual(["trace_gaps", ["WS01"], [chip]]);
    expect(await screen.findByText(`trace = ${trace}`)).toBeInTheDocument();
    expect(screen.queryByText("Routine hidden")).toBeNull();
  });

  it("dataset: grouped by what the finding names", async () => {
    only(finding("channel_window", "Security covers 4 days", datasetOpen({ group_by: ["Channel"] })));
    const user = await openRecent();
    await user.click(await within(overview()).findByRole("button", { name: "grouped rows → Security covers 4 days" }));
    await screen.findByRole("tab", { name: /mock_events · WS01/, selected: true });
    await waitFor(() => expect(callsOf("grid_groups").length).toBeGreaterThan(0));
    expect((callsOf("grid_groups")[0].args as { by: string[] }).by).toEqual(["Channel"]);
  });

  it("dataset: over the finding's date range", async () => {
    const range = {
      id: "dr-0011", label: "TimeCreated 2026-01-01 23:00 – 2026-01-03 03:00", enabled: true, origin: "date_range" as const,
      filter: { column: "TimeCreated", op: "between" as const, value: ["2026-01-01T23:00:00.000000Z", "2026-01-03T03:00:00.000000Z"] as [string, string], case_sensitive: false },
    };
    only(finding("blackout_gap", "26 h with no events", datasetOpen({
      chips: [range], date_range: ["2026-01-01T23:00:00.000000Z", "2026-01-03T03:00:00.000000Z"], date_range_shown: ["2026-01-01 23:00:00", "2026-01-03 03:00:00"],
    }), "info"));
    const user = await openRecent();
    await user.click(await within(overview()).findByRole("button", { name: "show gap → 26 h with no events" }));
    await screen.findByRole("tab", { name: /mock_events · WS01/, selected: true });
    const state = await firstGridState();
    expect(state.chips).toEqual([range]);
  });

  it("tool_log: the tool log dialog, focus back on the link when it closes", async () => {
    only(finding("tool_failed", "PETriage failed on WS01: exit 5", {
      kind: "tool_log", source_id: 1, host: "WS01", tool: "PETriage", error: "exit 5", reason_samples: ["PETriage exited with status 5", HOSTILE], records: 12, failed: 3,
    }));
    const user = await openRecent();
    const link = await within(overview()).findByRole("button", { name: "tool log → PETriage failed on WS01: exit 5" });
    await user.click(link);
    const dialog = await screen.findByRole("dialog", { name: "Tool log: PETriage on WS01" });
    expect(dialog.textContent).toContain("PETriage failed on WS01: exit 5");
    // The manifest's own words and counts, each as text.
    const field = (name: string) => within(dialog).getByText(name).nextElementSibling?.textContent;
    expect(field("Error")).toBe("exit 5");
    expect(field("Records")).toBe("12");
    expect(field("Failed")).toBe("3");
    expect(within(dialog).getByText("PETriage exited with status 5")).toBeInTheDocument();
    expect(within(dialog).getByText(displaySafe(HOSTILE))).toBeInTheDocument();
    expect(dialog.querySelector("img")).toBeNull();
    expect(dialog).toContainElement(document.activeElement as HTMLElement);
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(link).toHaveFocus();
  });

  it("inventory: the note's detail as text", async () => {
    only(finding("inventory_notes", "Run 20260120 dropped an override", { kind: "inventory", source_id: 2, detail_json: '{"kind":"dropped_override","path":"C:\\\\x"}' }, "amber", null));
    const user = await openRecent();
    const link = await within(overview()).findByRole("button", { name: "note → Run 20260120 dropped an override" });
    await user.click(link);
    const dialog = await screen.findByRole("dialog", { name: "Inventory note" });
    expect(dialog.textContent).toContain('{"kind":"dropped_override","path":"C:\\\\x"}');
    await user.click(within(dialog).getByRole("button", { name: "Close" }));
    expect(link).toHaveFocus();
  });

  it("conversion_failures: the dataset with the conversion-failure filter on the column", async () => {
    only(finding("conversion_failures", "mock_events.TimeCreated: 1 value failed to convert", { kind: "conversion_failures", relation: "mock_events", column: "TimeCreated" }, "amber", null));
    const user = await openRecent();
    await user.click(await within(overview()).findByRole("button", { name: "show rows → mock_events.TimeCreated: 1 value failed to convert" }));
    await screen.findByRole("tab", { name: /mock_events · TimeCreated did not convert/, selected: true });
    const state = await firstGridState();
    expect(state.hosts).toEqual([]);
    expect(state.chips.map((c) => c.filter)).toEqual([{ column: "TimeCreated", op: "conversion_failed", value: null, case_sensitive: false }]);
  });

  it("declare_zone: the column's type and zone, the engine's refusal shown in place", async () => {
    const declare = finding("undeclared_zone", "mock_events.LocalTime has no zone", { kind: "declare_zone", relation: "mock_events", column: "LocalTime" }, "info", null);
    only(declare);
    const user = await openRecent();
    const link = await within(overview()).findByRole("button", { name: "declare zone → mock_events.LocalTime has no zone" });
    await user.click(link);
    const dialog = await screen.findByRole("dialog", { name: "Declare type and zone: mock_events.LocalTime" });
    expect(dialog).toContainElement(document.activeElement as HTMLElement);
    await within(dialog).findByText("Now: TIMESTAMP · unknown.");

    // `local` is offered (the contract has it) and the engine refuses it: the dialog stays, saying why.
    await user.selectOptions(within(dialog).getByRole("combobox", { name: "Zone" }), "local");
    await user.click(within(dialog).getByRole("button", { name: "Declare" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("local time semantics are not supported yet");
    expect(callsOf("column_declare")).toHaveLength(1);

    // The checks answer as the engine would once the zone is declared: the finding is gone.
    overrideCommand("attention", () => (callsOf("column_declare").length < 2 ? [ran("undeclared_zone", "A check", [declare])] : [ran("undeclared_zone", "A check", [])]));
    await user.selectOptions(within(dialog).getByRole("combobox", { name: "Zone" }), "utc");
    await user.click(within(dialog).getByRole("button", { name: "Declare" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(callsOf("column_declare")[1].args).toEqual({ relation: "mock_events", column: "LocalTime", sqlType: "TIMESTAMP", semantics: "utc" });
    // The write is the catalog's: the checks are read again and the finding goes; focus is on the panel's heading.
    await waitFor(() => expect(link).not.toBeInTheDocument());
    expect(within(attentionRegion()).getByRole("heading", { name: /Needs attention · 0/ })).toHaveFocus();
  });

  it("pick_one_to_type_it: the primary-time picker types a column and makes it the primary time, in one call", async () => {
    // Coverage answers as the engine would: the row has no time until the pick is written, then it has one, and its
    // "pick one to type it" is gone.
    const base = coverageFixture();
    const untimed = { primary_time: null, earliest: null, latest: null, earliest_shown: null, latest_shown: null, earliest_us: null, latest_us: null, time_semantics: null };
    overrideCommand("coverage", () =>
      ({ ...base, rows: [row("mock_hayabusa", callsOf("primary_time_set").length === 0 ? untimed : { primary_time: "RuleTitle", time_semantics: "unknown" })] }));
    const user = await openRecent();
    const pick = await within(overview()).findByRole("button", { name: "pick a primary time for mock_hayabusa" });
    await user.click(pick);
    const dialog = await screen.findByRole("dialog", { name: "Primary time: mock_hayabusa" });
    const column = await within(dialog).findByRole("combobox", { name: "Column" });
    // The typed time is offered first; picking it needs no zone.
    expect(column).toHaveValue("Timestamp");
    expect(within(dialog).queryByRole("combobox", { name: "Its zone" })).toBeNull();

    // Another column is typed as a time on the way, in the zone chosen.
    await user.selectOptions(column, "RuleTitle");
    await user.selectOptions(within(dialog).getByRole("combobox", { name: "Its zone" }), "unknown");
    await user.click(within(dialog).getByRole("button", { name: "Type it and use it" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    // One write (ruling R-12c): the type, the zone and the choice together.
    expect(callsOf("column_declare")).toHaveLength(0);
    expect(callsOf("primary_time_set").map((c) => c.args)).toEqual([{ relation: "mock_hayabusa", column: "RuleTitle", sqlType: "TIMESTAMP", semantics: "unknown" }]);
    // The opener goes with the re-read; focus is on the row's own header, which stays.
    await waitFor(() => expect(within(coverageTable()).queryByRole("button", { name: "pick a primary time for mock_hayabusa" })).toBeNull());
    expect(pick).not.toBeInTheDocument();
    expect(within(coverageTable()).getByRole("rowheader", { name: "mock_hayabusa" })).toHaveFocus();
  });

  it("pick_one_to_type_it: picking a typed time sends no type", async () => {
    const base = coverageFixture();
    overrideCommand("coverage", () => ({ ...base, rows: [row("mock_hayabusa", { primary_time: null })] }));
    const user = await openRecent();
    await user.click(await within(overview()).findByRole("button", { name: "pick a primary time for mock_hayabusa" }));
    const dialog = await screen.findByRole("dialog", { name: "Primary time: mock_hayabusa" });
    await within(dialog).findByRole("combobox", { name: "Column" });
    await user.click(within(dialog).getByRole("button", { name: "Use it" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(callsOf("primary_time_set").map((c) => c.args)).toEqual([{ relation: "mock_hayabusa", column: "Timestamp", sqlType: null, semantics: null }]);
  });

  it("pick_one_to_type_it: a refusal keeps the picker open and sets nothing", async () => {
    const base = coverageFixture();
    overrideCommand("coverage", () => ({ ...base, rows: [row("mock_hayabusa", { primary_time: null })] }));
    const user = await openRecent();
    await user.click(await within(overview()).findByRole("button", { name: "pick a primary time for mock_hayabusa" }));
    const dialog = await screen.findByRole("dialog", { name: "Primary time: mock_hayabusa" });
    await user.selectOptions(await within(dialog).findByRole("combobox", { name: "Column" }), "Details");
    await user.selectOptions(within(dialog).getByRole("combobox", { name: "Its zone" }), "local");
    await user.click(within(dialog).getByRole("button", { name: "Type it and use it" }));
    expect(await within(dialog).findByRole("alert")).toHaveTextContent("local time semantics are not supported yet");
    // The one call was refused whole: nothing was typed, and the picker stays open to try again.
    expect(callsOf("primary_time_set")).toHaveLength(1);
    expect(callsOf("column_declare")).toHaveLength(0);
    expect(screen.getByRole("dialog", { name: "Primary time: mock_hayabusa" })).toBeInTheDocument();
    const cols = (await mockCall("columns", { relation: "mock_hayabusa", slot: "check", queryId: "check" })) as ColumnMeta[];
    expect(cols.find((c) => c.name === "Details")?.sql_type).toBeNull();
  });
});
