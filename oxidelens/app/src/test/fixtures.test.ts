import { describe, expect, it } from "vitest";
import * as fx from "./fixtures";

// The recorded answers (src/test/fixtures/*.json, written by `cargo test -p oxl-app --test record_fixtures --
// --ignored`) must still have the shape the generated TypeScript types name; the loaders check it at runtime, so a
// change in the Rust serde shapes fails here instead of hiding behind a cast.
describe("recorded fixtures", () => {
  it("covers every file in the fixtures folder", () => {
    const onDisk = Object.keys(import.meta.glob("./fixtures/*.json"))
      .map((p) => p.replace("./fixtures/", "").replace(".json", ""))
      .sort();
    expect(Object.keys(fx.FIXTURES).sort()).toEqual(onDisk);
    expect(onDisk.length).toBeGreaterThanOrEqual(12);
  });

  it("loads every fixture (its shape is checked by tsc against the generated types: see fixtures.ts)", () => {
    for (const [name, load] of Object.entries(fx.FIXTURES)) expect(load(), name).toBeTruthy();
  });

  it("returns independent copies", () => {
    fx.caseSummary().name = "changed";
    expect(fx.caseSummary().name).toBe("WS01 triage");
  });

  it("holds what the screen tests rely on", () => {
    const summary = fx.caseSummary();
    expect(summary.format).toBe(7);
    expect(summary.mark_counts.by_relation.map((r) => [r.relation, r.suspicious])).toEqual([["evtxtriage_events", 1]]);
    expect(summary.hosts).toEqual(["SRV01", "WS01"]);
    const page = fx.gridPageEvents();
    expect(page.cells.length).toBe(page.row_ids.length);
    for (const row of page.cells) expect(row.length).toBe(page.columns.length);
    expect(page.marks).toContain("suspicious");
    expect(fx.gridPageEventsNy().zone).toBe("America/New_York");
    expect(fx.hostZones().map((z) => z.iana)).toEqual(["Etc/UTC", "America/New_York"]);
    expect(fx.rowViewFirst().fields.length).toBe(fx.rowViewFirst().detail.fields.length);
    expect(fx.viewsList().items.length).toBeGreaterThan(0);
    expect(fx.sessions()[0].relations.length).toBeGreaterThan(0);
    // Step 4's answers: a find that searched relations without a hit, a stack whose chips open its rarest value, a
    // notebook with an agent's query among the case's own.
    const find = fx.findRunIp();
    expect(find.searched.length).toBeGreaterThan(find.no_hit.length);
    expect(find.no_hit.length).toBeGreaterThan(0);
    expect(fx.stackChannel().rows.length).toBeGreaterThan(1);
    expect(fx.stackOpenChipsChannel().length).toBe(1);
    // Review Focus 4: NULL and the empty string are two values, apart from the texts that read like them.
    expect(fx.stackGaps().rows.map((r) => [r.values[0], r.kinds[0]])).toEqual([
      [null, "null"], ["", "empty"], ["(empty)", "text"], ["(null)", "text"], ["it's", "text"], ["x", "text"],
    ]);
    expect(fx.stackOpenChipsGaps().map((o) => o.key)).toEqual(fx.stackGaps().rows.map((r) => r.key));
    // The stacks the mock replays, each counting the rows its state's count_view counts; a stack longer than a page.
    for (const a of fx.stackAnswers()) {
      expect(a.stack.rows_counted, a.by.join()).toBe(a.counts.rows);
      expect(a.opens.map((o) => o.key)).toEqual(a.stack.rows.map((r) => r.key));
    }
    expect(fx.stackAnswers().map((a) => a.by.length)).toContain(4);
    expect(fx.stackMany().map((p) => [p.offset, p.stack.rows.length, p.stack.truncated])).toEqual([[0, 1000, true], [1000, 5, false]]);
    expect(fx.notebookList().filter((q) => q.stack).every((q) => q.set === "starter")).toBe(true);
    expect(fx.notebookList().filter((q) => q.set === "case").map((q) => q.agent)).toEqual([false, true]);
    // Review Focus 5: a hostile file's report (markup with a bidi override kept as a title, SQL that writes kept as text,
    // three skipped) and the files refused whole before they are parsed.
    const imports = fx.notebookImportAnswers();
    const mixed = imports.find((r) => r.file === "notebook.json")!;
    expect(mixed.report!.skipped.map((s) => s.index)).toEqual([3, 4, 5]);
    expect(mixed.added.some((q) => q.title.includes("<img") && q.title.includes("‮"))).toBe(true);
    expect(mixed.added.map((q) => q.sql)).toContain("DELETE FROM ox.entry");
    expect(imports.filter((r) => r.error !== null).map((r) => [r.file, r.added.length])).toEqual([
      ["too_large.json", 0], ["unknown_format.json", 0], ["unknown_version.json", 0], ["too_many.json", 0],
    ]);
    // The entries whose candidates the mock replays, each page with the size it was asked with: `mixed` in the window's
    // page and two smaller sizes, `many` in two pages of the window's size.
    const pagesOf = (e: fx.RecordedCandidates) => e.pages.map((p) => [p.limit, p.page.items.length, p.page.truncated]);
    expect(fx.entryCandidates().map((e) => [e.name, e.evidence.length, pagesOf(e)])).toEqual([
      ["mixed", 18, [[100, 14, false], [5, 5, true], [5, 5, true], [5, 4, false], [7, 7, true], [7, 7, false]]],
      ["many", 120, [[100, 100, true], [100, 20, false]]],
    ]);
    // The agent's case's review queue: five items oldest first, each decided both ways, the batch's rows rows the mock
    // has, and each proposal's change before and after.
    const review = fx.reviewQueue();
    expect(review.queue.items.map((i) => [i.item.kind, i.item.id, i.state])).toEqual([
      ["entry", "E-2", "unreviewed"], ["record", "I-1", "unreviewed"], ["batch", "1", "open"],
      ["proposal", "1", "open"], ["proposal", "2", "open"],
    ]);
    expect(review.counts).toEqual({ entries: 1, records: 1, batches: 1, proposals: 2, total: 5 });
    expect(review.proposals.map((p) => [p.id, p.kind, p.state])).toEqual([[1, "entry_edit", "open"], [2, "link_add", "open"]]);
    expect(review.batches.map((b) => [b.id, b.rows.length])).toEqual([[1, 3]]);
    expect(review.accepted.map((d) => d.answer.state)).toEqual(["reviewed", "reviewed", "accepted", "accepted", "accepted"]);
    expect(review.rejected.map((d) => d.answer.state)).toEqual(["deleted", "deleted", "rejected", "rejected", "rejected"]);
    expect(review.rejected.find((d) => d.item.kind === "batch")!.batch_rows).toEqual([]);
    expect(fx.sqlCheckOk().ok).toBe(true);
    expect(fx.sqlCheckRefused().ok).toBe(false);
  });
});
