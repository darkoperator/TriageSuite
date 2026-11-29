// What the Overview's links open, as dataset tabs: the engine names the relation, the host, the chips, the grouping and
// the date range (`FindingOpen`), and these turn them into ordinary scoped tabs (a seed), saved with the case's tabs.
// Nothing here decides what a finding shows: the chips are the engine's, applied as they come.
import type { Chip } from "../contract/generated/Chip";
import type { FindingOpen } from "../contract/generated/FindingOpen";
import { clipLabel, hash, leaf } from "../grid/chips";
import { initialGridState } from "../grid/gridState";
import { stableKey } from "../grid/useGridData";
import type { Tab } from "../shell/tabs";

/** A tab title short enough for the strip (the full text is the finding's own line). */
const title = (parts: string[]) => {
  const t = parts.join(" · ");
  return [...t].length > 80 ? [...t].slice(0, 79).join("") + "…" : t;
};

const scopedTab = (relation: string, hosts: string[], chips: Chip[], by: string[], name: string[]): Tab => ({
  id: `overview:${hash(stableKey([relation, hosts, chips, by]))}`,
  kind: "dataset",
  relation,
  title: title([relation, ...name]),
  seed: { state: { ...initialGridState(relation), hosts, chips }, by },
});

/** A finding's dataset: scoped to its host, with its chips (a date range among them) and its grouping. */
export function findingTab(open: Extract<FindingOpen, { kind: "dataset" }>): Tab {
  const hosts = open.host === null ? [] : [open.host];
  const name = [...hosts, ...open.chips.map((c) => c.label), ...(open.group_by.length > 0 ? [`by ${open.group_by.join(", ")}`] : [])];
  return scopedTab(open.relation, hosts, open.chips, open.group_by, name);
}

/** A column's conversion failures: the step 2 filter (`conversion_failed`) on that column. */
export function conversionTab(relation: string, column: string): Tab {
  const label = clipLabel(`${column} did not convert`);
  const chip: Chip = { id: `cf-${hash(column)}`, label, enabled: true, origin: "advanced", filter: leaf(column, "conversion_failed") };
  return scopedTab(relation, [], [chip], [], [label]);
}

/** A coverage count: the dataset scoped to that host. */
export function hostTab(relation: string, host: string): Tab {
  return scopedTab(relation, [host], [], [], [host]);
}

/**
 * A coverage count of the loose-file column: the rows with no host. A relation with a host column is narrowed to the
 * rows whose host is empty; one without (a loose file) has no other rows, so it opens whole (null).
 */
export function looseTab(relation: string, hostColumn: string | null): Tab | null {
  if (hostColumn === null) return null;
  const label = clipLabel(`${hostColumn} is empty`);
  const chip: Chip = { id: `lf-${hash(hostColumn)}`, label, enabled: true, origin: "advanced", filter: leaf(hostColumn, "is_empty") };
  return scopedTab(relation, [], [chip], [], ["no host"]);
}
