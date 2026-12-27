import { Node, Rect, Txt, makeScene2D } from "@motion-canvas/2d";
import { createRef, waitFor } from "@motion-canvas/core";
import { playScene } from "../lib/caption";
import { Shot } from "../lib/shot";
import { MONO_FONT, STAGE, UI_FONT, token } from "../lib/theme";

export default makeScene2D(function* (view) {
  const timeline = new Shot("timeline-final", { visible: true });
  const iocs = new Shot("records-final");
  const exported = new Shot("export");
  const end = createRef<Rect>();
  const stage = (
    <Node>
      {timeline.node}
      {iocs.node}
      {exported.node}
      <Rect ref={end} {...STAGE} radius={14} fill={token("--bg")} opacity={0}>
        <Txt text="The whole walkthrough, step by step" y={-80} fontFamily={UI_FONT} fontWeight={600} fontSize={52} fill={token("--text-2")} />
        <Txt text="docs/WALKTHROUGH.md" y={40} fontFamily={MONO_FONT} fontWeight={700} fontSize={92} fill={token("--accent-text")} />
      </Rect>
    </Node>
  ) as Node;
  yield* playScene(view, "join", stage, [
    function* () {
      yield* waitFor(0.6);
      yield* timeline.zoom(0.9);
    },
    function* () {
      yield* iocs.appear();
      yield* iocs.zoom(0.8);
    },
    function* () {
      yield* exported.appear();
      yield* exported.zoom(0.9, { x: 1000, y: 0, w: 920, h: 450 });
      yield* exported.outline({ x: 1478, y: 52, w: 304, h: 121 });
    },
    function* () {
      yield* end().opacity(1, 0.4);
    },
  ]);
});
