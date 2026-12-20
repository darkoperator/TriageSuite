// What the Find tab's links open: the whole find as one merged, time-ordered tab (`MergedSource::Find`), and one result
// line's rows (a hit's, or a common note's) as a dataset tab. Nothing here decides what matches: the merged tab is the
// engine's own list of the find, and a line's rows are what its `open` chips select, applied exactly as the engine gave
// them (ruling R-13b).
import type { FindCommon } from "../contract/generated/FindCommon";
import type { FindHit } from "../contract/generated/FindHit";
import type { FindRequest } from "../contract/generated/FindRequest";
import { hash } from "../grid/chips";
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

/** One result line's rows: its dataset with the hit's `open` chips, which select exactly the rows it counts. */
export function hitRowsTab(hit: FindHit | FindCommon): Tab {
  return {
    id: `find-rows:${hash(stableKey([hit.relation, hit.open]))}`,
    kind: "dataset",
    relation: hit.relation,
    title: [hit.relation, ...hit.open.map((c) => c.label)].join(" · "),
    seed: { state: { ...initialGridState(hit.relation), chips: hit.open }, by: [] },
  };
}
