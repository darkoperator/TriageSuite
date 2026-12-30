import { Node, makeScene2D } from "@motion-canvas/2d";
import { waitFor } from "@motion-canvas/core";
import { playScene } from "../lib/caption";
import { Shot } from "../lib/shot";

export default makeScene2D(function* (view) {
  const attention = new Shot("attention", { visible: true });
  const hayabusa = new Shot("hayabusa");
  const find = new Shot("find-ip");
  const stack = new Shot("stack-rare");
  const marked = new Shot("rows-marked");
  const entry = new Shot("timeline-entry");
  const records = new Shot("records");
  const timeline = new Shot("timeline-standalone");
  const stage = (
    <Node>{[attention, hayabusa, find, stack, marked, entry, records, timeline].map((shot) => shot.node)}</Node>
  ) as Node;
  yield* playScene(view, "standalone", stage, [
    function* () {
      yield* waitFor(0.5);
      yield* attention.zoom(0.9);
      yield* attention.outline({ x: 434, y: 536, w: 1390, h: 74 });
      yield* attention.click([1560, 690], [1752, 553], 0.7);
    },
    function* () {
      yield* hayabusa.appear();
      yield* hayabusa.zoom(0.8);
      yield* hayabusa.outline({ x: 486, y: 458, w: 830, h: 92 });
    },
    function* () {
      yield* find.appear();
      yield* find.zoom(0.8);
      yield* find.outline({ x: 414, y: 162, w: 750, h: 38 });
      yield* find.outline({ x: 434, y: 742, w: 546, h: 24 });
    },
    function* () {
      yield* stack.appear();
      yield* stack.zoom(0.8);
      yield* stack.outline({ x: 424, y: 438, w: 1424, h: 48 });
    },
    function* () {
      yield* marked.appear();
      yield* marked.zoom(0.7, { x: 392, y: 340, w: 1490, h: 290 });
      yield* marked.outline({ x: 404, y: 458, w: 1468, h: 26 }, "--suspicious");
      yield* waitFor(0.5);
      yield* marked.zoom(0.8, { x: 0, y: 630, w: 920, h: 450 });
      yield* marked.outline({ x: 20, y: 1032, w: 638, h: 16 });
    },
    function* () {
      yield* entry.appear();
      yield* entry.zoom(0.9, { x: 1000, y: 110, w: 900, h: 500 });
      yield* entry.outline({ x: 1470, y: 300, w: 397, h: 298 });
    },
    function* () {
      yield* records.appear();
      yield* records.outline({ x: 657, y: 60, w: 340, h: 33 });
      yield* records.zoom(0.8, { x: 392, y: 50, w: 1506, h: 640 });
      yield* records.outline({ x: 1470, y: 389, w: 397, h: 75 });
    },
    function* () {
      yield* timeline.appear();
      yield* timeline.zoom(0.8);
    },
  ]);
});
