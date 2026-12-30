import { Node, Txt, makeScene2D } from "@motion-canvas/2d";
import { createRef, sequence, waitFor } from "@motion-canvas/core";
import { banner } from "../lib/banner";
import { playScene } from "../lib/caption";
import { monoLine } from "../lib/terminal";
import { UI_FONT, token } from "../lib/theme";

/** Its characters are 20 whole pixels wide, so the banner's blocks meet without a seam. */
const SIZE = 100 / 3;
const ROW = 44;

export default makeScene2D(function* (view) {
  const rows = banner();
  const columns = Math.max(...rows.map((runs) => [...runs.map((run) => run.text).join("")].length));
  const lines = rows.map((runs, index) => {
    const line = monoLine(runs, SIZE);
    line.position([(-columns * SIZE * 0.6) / 2, index * ROW]).opacity(0);
    return line;
  });
  const roles = createRef<Node>();
  const stage = (
    <Node y={-330}>
      {lines}
      <Node ref={roles} y={610} opacity={0}>
        <Txt fontFamily={UI_FONT} fontSize={40} fill={token("--text-2")}>
          <Txt text="TriageSuite" fontWeight={700} fill={token("--accent-text")} />
          <Txt text=" reads the evidence" fontWeight={500} />
        </Txt>
        <Txt fontFamily={UI_FONT} fontSize={40} fill={token("--text-2")} y={64}>
          <Txt text="OxideLens" fontWeight={700} fill={token("--accent-text")} />
          <Txt text=" is where you work the case" fontWeight={500} />
        </Txt>
      </Node>
    </Node>
  ) as Node;
  yield* playScene(view, "title", stage, [
    function* () {
      yield* sequence(0.07, ...lines.map((line) => line.opacity(1, 0.25)));
      yield* waitFor(0.5);
      yield* roles().opacity(1, 0.4);
    },
    function* () {
      yield* waitFor(0); // The picture stays; only the caption changes.
    },
  ]);
});
