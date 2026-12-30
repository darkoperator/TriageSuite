import { Node, Rect, Txt, makeScene2D } from "@motion-canvas/2d";
import { sequence, waitFor } from "@motion-canvas/core";
import { playScene } from "../lib/caption";
import { STAGE, UI_FONT, token } from "../lib/theme";

const CARDS = [
  {
    x: -470,
    ask: "AI not allowed on this case?",
    title: "On your own",
    lines: ["Find, stack and mark the rows,", "and write the timeline yourself"],
    ink: "--accent-text",
    edge: "--accent",
  },
  {
    x: 470,
    ask: "AI allowed?",
    title: "With an agent",
    lines: ["It proposes findings with evidence.", "You accept, edit or reject each one"],
    ink: "--agent",
    edge: "--agent",
  },
] as const;

export default makeScene2D(function* (view) {
  const cards = CARDS.map(({ x, ask, title, lines, ink, edge }) => (
    <Rect x={x} width={880} height={560} radius={20} fill={token("--card")} stroke={token(edge)} lineWidth={3} opacity={0}>
      <Txt text={ask} y={-150} fontFamily={UI_FONT} fontWeight={600} fontSize={50} fill={token("--text")} />
      <Txt text={title} y={-10} fontFamily={UI_FONT} fontWeight={700} fontSize={68} fill={token(ink)} />
      {lines.map((line, index) => (
        <Txt text={line} y={120 + index * 56} fontFamily={UI_FONT} fontWeight={500} fontSize={40} fill={token("--text-2")} />
      ))}
    </Rect>
  )) as Rect[];
  const stage = (<Node y={STAGE.y}>{cards}</Node>) as Node;
  yield* playScene(view, "split", stage, [
    function* () {
      yield* waitFor(0.4);
      yield* sequence(1, ...cards.map((card) => card.opacity(1, 0.5)));
    },
  ]);
});
