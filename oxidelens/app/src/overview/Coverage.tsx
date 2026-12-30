// Dataset coverage (screen 03): one row per relation as `coverage` answers it, a cell per host plus the loose-file
// column, the earliest and latest time on the relation's primary time (the engine's text in the display zone, `?tz`
// when it is not UTC), a span bar on the axis the engine returns, and the typed columns with their conversion failures.
// Then the manifest's tools that wrote no relation, so a tool that ran and wrote nothing is listed, never left out.
//
// The bars are placed by scaling the engine's microseconds between the engine's axis ends; nothing here reads a time.
// A `?tz` row has no microseconds and gets no bar (ruling R-7c), and neither does a relation of traces. The table sorts
// by any column only while it holds every relation: a cut list (ruling R-7b) is shown in the engine's order and says so.
import { Fragment, useMemo, useState, type ReactNode } from "react";
import type { Coverage as CoverageData } from "../contract/generated/Coverage";
import type { CoverageRow } from "../contract/generated/CoverageRow";
import type { HostCell } from "../contract/generated/HostCell";
import { isTrace } from "../records/TraceMarks";
import { displaySafe } from "../text";

const fmt = (n: number) => n.toLocaleString("en-US");

export interface CoverageActions {
  /** A host's count: the dataset scoped to that host. */
  openHost(relation: string, host: string): void;
  /** The loose-file column's count: the rows with no host. */
  openLoose(relation: string): void;
}

/** What a sort key is: a column of the table. A host column is its index in `Coverage.hosts`. */
type SortBy = { col: "relation" | "tool" | "loose" | "earliest" | "latest" | "typed" } | { col: "host"; index: number };
type Sort = { by: SortBy; descending: boolean };

/** An absent cell sorts after every count, in either direction: none, then failed, then not run. */
const ABSENT_RANK: Record<Exclude<HostCell["kind"], "rows">, number> = { none: 0, failed: 1, not_run: 2 };

/** Compares two rows by a key; `null` (absent) values go last whatever the direction. */
function compare(a: number | string | null, b: number | string | null, descending: boolean, absentA = 0, absentB = 0): number {
  if (a === null || b === null) {
    if (a === null && b === null) return absentA - absentB;
    return a === null ? 1 : -1;
  }
  const d = a < b ? -1 : a > b ? 1 : 0;
  return descending ? -d : d;
}

function cellKey(c: HostCell): [number | null, number] {
  return c.kind === "rows" ? [c.rows, 0] : [null, ABSENT_RANK[c.kind]];
}

function sortRows(rows: CoverageRow[], sort: Sort | null): CoverageRow[] {
  if (sort === null) return rows;
  const by = sort.by;
  const key = (r: CoverageRow): [number | string | null, number] => {
    switch (by.col) {
      case "relation": return [r.relation, 0];
      case "tool": return [r.tool, 0];
      case "loose": return cellKey(r.loose);
      case "host": return cellKey(r.cells[by.index] ?? { kind: "not_run" });
      // A `?tz` time and a trace's have no microseconds: they are not ordered against the others, and sort with the absent.
      case "earliest": return [r.earliest_us, 0];
      case "latest": return [r.latest_us, 0];
      case "typed": return [r.typed, 0];
    }
  };
  return rows
    .map((r, i) => ({ r, i, k: key(r) }))
    .sort((x, y) => compare(x.k[0], y.k[0], sort.descending, x.k[1], y.k[1]) || x.i - y.i)
    .map((x) => x.r);
}

const sameKey = (a: SortBy, b: SortBy) => a.col === b.col && (a.col !== "host" || (b.col === "host" && a.index === b.index));

/** A host cell: a count that opens the rows, or what the absence is. */
function Cell({ cell, label, onOpen }: { cell: HostCell; label: string; onOpen: (() => void) | null }): ReactNode {
  switch (cell.kind) {
    case "rows":
      return cell.rows === 0 || onOpen === null ? (
        <span>{fmt(cell.rows)}</span>
      ) : (
        <button type="button" className="link-button cov-count" aria-label={`${label}: ${fmt(cell.rows)} rows`} onClick={onOpen}>
          {fmt(cell.rows)}
        </button>
      );
    case "none":
      return <span className="cov-none" title="the tool ran on this host and wrote nothing">none</span>;
    case "failed":
      return <span className="cov-failed" title="the tool failed on this host">failed</span>;
    case "not_run":
      return <span className="cov-dash" title="this host's run did not run the tool">—</span>;
  }
}

/** Where a span bar sits on the engine's axis, as fractions of its width; null when the row has no UTC span. */
function span(r: CoverageRow, from: number | null, to: number | null): { left: number; width: number } | null {
  if (from === null || to === null || r.earliest_us === null || r.latest_us === null) return null;
  const whole = to - from;
  const at = (us: number) => (whole <= 0 ? 0 : Math.min(1, Math.max(0, (us - from) / whole)));
  const left = at(r.earliest_us);
  return { left, width: Math.max(0, at(r.latest_us) - left) };
}

/** Why a row has a primary time and no span bar. */
function noBar(r: CoverageRow): string {
  if (isTrace(r.relation, r.kind)) return "no bar: a trace covers no log";
  return r.time_semantics !== null && r.time_semantics !== "utc" ? "no bar: its zone is not known" : "no time in its rows";
}

export default function Coverage({
  coverage, error, onPickPrimaryTime, actions,
}: {
  coverage: CoverageData | null;
  error: string | null;
  /** "pick one to type it": the primary-time picker. */
  onPickPrimaryTime(relation: string): void;
  actions: CoverageActions;
}): ReactNode {
  const [sort, setSort] = useState<Sort | null>(null);
  const whole = coverage !== null && !coverage.relations_truncated;
  const rows = useMemo(() => (coverage === null ? [] : whole ? sortRows(coverage.rows, sort) : coverage.rows), [coverage, whole, sort]);

  if (error !== null) return <p className="overview-note overview-error" role="alert">{`The coverage could not be read: ${displaySafe(error)}`}</p>;
  if (coverage === null) return <p className="overview-note">Reading the coverage…</p>;

  const c = coverage;
  const toggle = (by: SortBy) =>
    setSort((s) => (s !== null && sameKey(s.by, by) ? { by, descending: !s.descending } : { by, descending: false }));
  const header = (by: SortBy, text: string, cls?: string) => {
    const on = sort !== null && whole && sameKey(sort.by, by);
    return (
      <th scope="col" className={cls} aria-sort={on ? (sort!.descending ? "descending" : "ascending") : undefined}>
        {whole ? (
          <button type="button" className="cov-sort" onClick={() => toggle(by)}>
            {text}
            {on && <span aria-hidden="true">{sort!.descending ? " ▾" : " ▴"}</span>}
          </button>
        ) : (
          text
        )}
      </th>
    );
  };
  const axis = c.axis_from_shown !== null && c.axis_to_shown !== null ? `${c.axis_from_shown} to ${c.axis_to_shown}` : "with no UTC time to place";
  const shownCount = `${fmt(c.rows.length)} of ${fmt(c.relations_total)} datasets shown`;

  return (
    <>
      {(c.relations_truncated || c.hosts_truncated || c.tools_truncated) && (
        <p className="overview-note">
          {[
            c.relations_truncated ? `${shownCount}; sorting needs the whole list, so they are in name order` : null,
            c.hosts_truncated ? `${fmt(c.hosts.length)} of ${fmt(c.hosts_total)} hosts shown` : null,
            c.tools_truncated ? `${fmt(c.tools.length)} of ${fmt(c.tools_total)} tools without a dataset shown` : null,
          ].filter(Boolean).join(" · ")}
        </p>
      )}
      <div className="cov-scroll">
        <table className="cov-table" aria-label="Dataset coverage">
          <thead>
            <tr>
              {header({ col: "relation" }, "Dataset")}
              {header({ col: "tool" }, "Tool")}
              {c.hosts.map((h, index) => (
                <Fragment key={h}>{header({ col: "host", index }, displaySafe(h), "num")}</Fragment>
              ))}
              {header({ col: "loose" }, "loose file", "num")}
              {header({ col: "earliest" }, "Earliest")}
              {header({ col: "latest" }, "Latest")}
              <th scope="col" className="cov-axis-head" title={displaySafe(axis)}>time covered</th>
              {header({ col: "typed" }, "Typed")}
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => {
              const name = displaySafe(r.relation);
              const bar = span(r, c.axis_from_us, c.axis_to_us);
              const tz = r.time_semantics !== null && r.time_semantics !== "utc";
              const time = (shown: string | null) => (shown === null ? "—" : `${displaySafe(shown)}${tz ? " ?tz" : ""}`);
              return (
                <tr key={r.relation}>
                  <th scope="row" className="cov-name" tabIndex={-1}>
                    <Breakable text={name} />
                  </th>
                  <td className="cov-tool">{r.tool === null ? "loose file" : displaySafe(r.tool)}</td>
                  {c.hosts.map((h, i) => (
                    <td key={h} className="num">
                      <Cell cell={r.cells[i] ?? { kind: "not_run" }} label={`Open ${name} on ${displaySafe(h)}`} onOpen={() => actions.openHost(r.relation, h)} />
                    </td>
                  ))}
                  <td className="num">
                    <Cell cell={r.loose} label={`Open ${name}, rows with no host`} onOpen={() => actions.openLoose(r.relation)} />
                  </td>
                  {r.primary_time === null ? (
                    <>
                      <td className="cov-time cov-dim">no typed time</td>
                      <td className="cov-time cov-dim">—</td>
                      <td className="cov-axis cov-dim">
                        {"no timestamp column declared · "}
                        <button type="button" className="link-button" aria-label={`pick a primary time for ${name}`} onClick={() => onPickPrimaryTime(r.relation)}>
                          pick one to type it
                        </button>
                      </td>
                    </>
                  ) : (
                    <>
                      <td className="cov-time">{time(r.earliest_shown)}</td>
                      <td className="cov-time">{time(r.latest_shown)}</td>
                      <td className="cov-axis">
                        {bar !== null ? (
                          <span className="cov-track" role="img" aria-label={`${name} covers ${time(r.earliest_shown)} to ${time(r.latest_shown)}`}>
                            <span className="cov-bar" style={{ left: `${bar.left * 100}%`, width: `max(2px, ${bar.width * 100}%)` }} />
                          </span>
                        ) : (
                          <span className="cov-dim">{noBar(r)}</span>
                        )}
                      </td>
                    </>
                  )}
                  <td className="cov-typed">
                    {fmt(r.typed)}
                    {r.conversion_failures > 0 && <span className="cov-failed">{` · ${fmt(r.conversion_failures)} failed`}</span>}
                  </td>
                </tr>
              );
            })}
            {c.tools.map((t) => (
              <tr key={`tool:${t.tool}`} className="cov-tool-row">
                <th scope="row" className="cov-name cov-dim">no dataset</th>
                <td className="cov-tool">{displaySafe(t.tool)}</td>
                {c.hosts.map((h, i) => (
                  <td key={h} className="num">
                    <Cell cell={t.cells[i] ?? { kind: "not_run" }} label="" onOpen={null} />
                  </td>
                ))}
                <td className="num"><span className="cov-dash" title="a tool of a run, not a loose file">—</span></td>
                <td className="cov-time cov-dim" colSpan={4}>it wrote no dataset</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="overview-note cov-footer">
        {[
          c.relations_truncated ? `+ ${fmt(c.relations_total - c.rows.length)} more datasets not shown` : null,
          displaySafe(`the bars share one axis, ${axis}`),
          whole ? "sort by any column" : null,
          "click a count to open that dataset filtered to that host",
          'a tool that ran and wrote nothing is listed as "none", never left out',
        ].filter(Boolean).join(" · ")}
      </p>
    </>
  );
}

/** A relation name that may break after each underscore, and nowhere else. */
function Breakable({ text }: { text: string }): ReactNode {
  const parts = text.split("_");
  return parts.map((p, i) => (
    <Fragment key={i}>
      {i < parts.length - 1 ? `${p}_` : p}
      {i < parts.length - 1 && <wbr />}
    </Fragment>
  ));
}
