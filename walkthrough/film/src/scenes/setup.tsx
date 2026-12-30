import { Node, makeScene2D } from "@motion-canvas/2d";
import { waitFor } from "@motion-canvas/core";
import { playScene } from "../lib/caption";
import { Shot } from "../lib/shot";

export default makeScene2D(function* (view) {
  const settings = new Shot("settings-found", { visible: true });
  const stage = (<Node>{settings.node}</Node>) as Node;
  yield* playScene(view, "setup", stage, [
    function* () {
      yield* waitFor(0.5);
      yield* settings.zoom(1, { x: 1000, y: 0, w: 920, h: 450 });
      yield* settings.outline({ x: 1868, y: 12, w: 32, h: 32 });
    },
    function* () {
      yield* settings.zoom(1);
      yield* settings.outline({ x: 571, y: 517, w: 778, h: 70 });
      yield* settings.outline({ x: 571, y: 738, w: 566, h: 51 });
    },
  ]);
});
