// What a Stack tab's links open. Nothing here decides what matches: a value's rows are what the engine's
// `stack_open_chips` select, added to the filter the stack is over, exactly as the engine gave them (as the Find tab's
// lines open, `find/open.ts`).
import type { Chip } from "../contract/generated/Chip";
import type { GridState } from "../contract/generated/GridState";
import { hash } from "../grid/chips";
import { stableKey } from "../grid/useGridData";
import type { Tab } from "../shell/tabs";

/** One combination's rows: the stack's relation over `over`, with the engine's chips for the combination added. */
export function valueRowsTab(over: GridState, chips: readonly Chip[]): Tab {
  const state: GridState = { ...over, chips: [...over.chips, ...chips] };
  return {
    id: `stack-rows:${hash(stableKey([state.relation, state.chips.map((c) => c.filter), state.search, state.hosts]))}`,
    kind: "dataset",
    relation: state.relation,
    title: [state.relation, ...state.chips.map((c) => c.label)].join(" · "),
    seed: { state, by: [] },
  };
}
