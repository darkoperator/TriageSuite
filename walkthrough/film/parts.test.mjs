// The parts of the film cover every frame once, and none starts inside a transition between scenes.
import assert from "node:assert/strict";
import { test } from "node:test";
import { split } from "./parts.mjs";

test("the parts cover every frame once, in order", () => {
  for (let workers = 1; workers <= 10; workers++) {
    const parts = split(3600, workers, [[1440, 1452], [3120, 3132]]);
    assert.ok(parts.length <= workers);
    let next = 0;
    for (const [first, last] of parts) {
      assert.equal(first, next);
      assert.ok(last >= first);
      next = last + 1;
    }
    assert.equal(next, 3600);
  }
});

test("no part starts inside a transition, or on its first or last frame", () => {
  for (const transition of [[1440, 1452], [1434, 1446], [1428, 1440]]) {
    const starts = split(3600, 10, [transition]).map(([first]) => first);
    assert.deepEqual(starts.filter((start) => start >= transition[0] && start <= transition[1]), []);
    assert.equal(starts[4], transition[1] + 1);
  }
});
