import { Node, Rect, Txt, makeScene2D } from "@motion-canvas/2d";
import { createRef, sequence, waitFor } from "@motion-canvas/core";
import { playScene } from "../lib/caption";
import { Shot } from "../lib/shot";
import { MONO_FONT, STAGE, UI_FONT, token } from "../lib/theme";

/** What docs/INSTALL.md says Setup leaves behind. */
const RESULT = [
  { where: "Start menu", what: ["OxideLens"] },
  { where: "PATH", what: ["TriageSuite", "oxidelens", "18 parsers"] },
];

export default makeScene2D(function* (view) {
  const welcome = new Shot("install-welcome", { visible: true });
  const details = new Shot("install-details", { zoomed: true });
  const result = createRef<Rect>();
  const rows = RESULT.map(({ where, what }, index) => (
    <Node y={-90 + index * 180} opacity={0}>
      <Txt text={where} x={-760} offset={[-1, 0]} fontFamily={UI_FONT} fontWeight={600} fontSize={48} fill={token("--muted")} />
      <Rect layout x={-360} offset={[-1, 0]} gap={28}>
        {what.map((name) => (
          <Rect fill={token("--raised")} stroke={token("--line-strong")} lineWidth={2} radius={10} padding={[16, 28]}>
            <Txt text={name} fontFamily={MONO_FONT} fontWeight={700} fontSize={42} fill={token("--accent-text")} />
          </Rect>
        ))}
      </Rect>
    </Node>
  )) as Node[];
  const stage = (
    <Node>
      {welcome.node}
      {details.node}
      <Rect ref={result} {...STAGE} radius={14} fill={token("--surface")} stroke={token("--line-strong")} lineWidth={3} opacity={0}>
        {rows}
      </Rect>
    </Node>
  ) as Node;
  yield* playScene(view, "install", stage, [
    function* () {
      yield* waitFor(0.5);
      yield* welcome.zoom(1);
      yield* welcome.click([1010, 700], [1130, 788], 0.7);
    },
    function* () {
      yield* details.appear();
      yield* waitFor(0.4);
      yield* details.zoom(0.9, { x: 604, y: 455, w: 710, h: 270 });
      yield* details.outline({ x: 627, y: 674, w: 226, h: 14 });
    },
    function* () {
      yield* result().opacity(1, 0.35);
      yield* sequence(0.35, ...rows.map((row) => row.opacity(1, 0.35)));
    },
  ]);
});
