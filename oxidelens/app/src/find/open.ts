// What the Find tab's links open: the whole find as one merged, time-ordered tab (`MergedSource::Find`), and one result
// line's rows as a dataset tab. Nothing here decides what matches: the merged tab is the engine's own list of the find.
import type { Chip } from "../contract/generated/Chip";
import type { FilterNode } from "../contract/generated/FilterNode";
import type { FindHit } from "../contract/generated/FindHit";
import type { FindRequest } from "../contract/generated/FindRequest";
import type { RelationInfo } from "../contract/generated/RelationInfo";
import { clipLabel, hash, leaf } from "../grid/chips";
import { initialGridState } from "../grid/gridState";
import { stableKey } from "../grid/useGridData";
import type { Tab } from "../shell/tabs";

/** Every hit of `request`, across the datasets, as one time-ordered merged tab; the same find switches to its tab. */
export function allHitsTab(request: FindRequest): Tab {
  return {
    id: `find-all:${hash(stableKey(request))}`,
    kind: "merged",
    relation: null,
    title: `All hits: ${request.value}`,
    merged: { source: { find: request } },
  };
}

/**
 * One result line's rows: its dataset, narrowed to the line's host and to the rows whose `column` matches. A find
 * matches a cell as a filter leaf does, without regard to case (query/find.rs): `exact` as `eq`, `contains` as
 * `contains`, so the chip is that leaf, and the find's time bounds (UTC text, as the date-range chip writes them) are
 * the same bounds on the primary time. A /24 find matches by the engine's own pattern, which no leaf here repeats, so
 * its lines have no tab of their own (null): their rows are in the merged tab of every hit.
 */
export function hitRowsTab(hit: FindHit, request: FindRequest, info: RelationInfo | undefined): Tab | null {
  if (request.mode === "subnet24") return null;
  const op = request.mode === "exact" ? "eq" : "contains";
  const parts: FilterNode[] = [leaf(hit.column, op, request.value)];
  const time = info?.primary_time ?? null;
  if (time !== null && request.from !== null) parts.push(leaf(time, "gte", request.from));
  if (time !== null && request.to !== null) parts.push(leaf(time, "lte", request.to));
  // A hit with no host on a relation that has a host column is the rows whose host is empty.
  const hostColumn = info?.host_column ?? null;
  if (hit.host === null && hostColumn !== null) parts.push(leaf(hostColumn, "is_empty"));
  const label = clipLabel(`${hit.column} ${op === "eq" ? "=" : "contains"} "${request.value}"`);
  const chip: Chip = {
    id: `fd-${hash(stableKey([hit.column, request]))}`, label, enabled: true, origin: "advanced",
    filter: parts.length === 1 ? parts[0] : { and: parts },
  };
  const hosts = hit.host === null ? [] : [hit.host];
  return {
    id: `find-rows:${hash(stableKey([hit.relation, hit.column, hit.host, request]))}`,
    kind: "dataset",
    relation: hit.relation,
    title: [hit.relation, ...hosts, label].join(" · "),
    seed: { state: { ...initialGridState(hit.relation), hosts, chips: [chip] }, by: [] },
  };
}
