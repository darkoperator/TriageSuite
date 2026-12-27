import { Node, makeScene2D } from "@motion-canvas/2d";
import { waitFor } from "@motion-canvas/core";
import raw from "@repo/target/walkthrough/film-input/run.cast?raw";
import { playScene } from "../lib/caption";
import { Shot } from "../lib/shot";
import { readCast } from "../lib/cast";
import { Terminal, playCast } from "../lib/terminal";
import { token } from "../lib/theme";

/** The recorded command of walkthrough/case/build-case.sh, with the capture's path left out. */
const COMMAND = [
  { text: "TriageSuite", color: token("--accent-text"), bold: true },
  { text: " run WEB01-collection.zip --out C:/Walkthrough/replay/run", color: token("--text") },
];

export default makeScene2D(function* (view) {
  const terminal = new Terminal("Terminal", { visible: true });
  const processing = new Shot("processing-tab");
  const overview = new Shot("overview", { zoomed: true });
  const failed: number[] = [];
  const stage = (
    <Node>
      {terminal.node}
      {processing.node}
      {overview.node}
    </Node>
  ) as Node;
  yield* playScene(view, "process", stage, [
    function* () {
      yield* waitFor(0.4);
      yield* terminal.type(COMMAND, 0.9);
      yield* playCast(terminal, readCast(raw), 2.6, failed);
    },
    function* () {
      yield* waitFor(0.2);
      for (const row of failed) yield* terminal.outline(row, row, "--danger", 46);
    },
    function* () {
      yield* processing.appear();
      yield* processing.zoom(0.9);
      yield* processing.outline({ x: 409, y: 207, w: 420, h: 66 }, "--in-progress");
    },
    function* () {
      yield* overview.appear();
      yield* overview.zoom(0.8, { x: 0, y: 0, w: 920, h: 450 });
      yield* overview.outline({ x: 405, y: 13, w: 304, h: 28 });
    },
  ]);
});
