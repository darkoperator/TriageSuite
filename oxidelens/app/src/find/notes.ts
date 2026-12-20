// The words a find says about a dataset it found the value in too many rows of (more than `FIND_BREAKDOWN_CAP`): the
// Find tab's note in place of its hits, and the line All hits and Mark all give for each dataset they left out. The
// left-out line is the engine's own sentence (`find::left_out_note`), word for word; `Find.test.tsx` pins it.
import type { FindCommon } from "../contract/generated/FindCommon";
import { FIND_BREAKDOWN_CAP } from "../contract/generated/limits";
import { displaySafe } from "../text";

const fmt = (n: number) => n.toLocaleString("en-US");

/** Why `relation` is not among the rows of All hits or Mark all, and how to include it. */
export const leftOutNote = (relation: string): string =>
  `\`${displaySafe(relation)}\` not included: found in more than ${fmt(FIND_BREAKDOWN_CAP)} rows. Break it down to include it.`;

/** The Find tab's line for a dataset found in too many rows to break down. */
export const commonNote = (c: FindCommon): string =>
  `Found in more than ${fmt(c.rows_at_least)} rows of ${displaySafe(c.relation)} — narrow the search, open the rows, or break it down`;
