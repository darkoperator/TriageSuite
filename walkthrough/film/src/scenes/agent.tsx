import { Node, makeScene2D } from "@motion-canvas/2d";
import { waitFor, type ThreadGenerator } from "@motion-canvas/core";
import { agentCommand } from "../lib/agent";
import { playScene } from "../lib/caption";
import { Shot } from "../lib/shot";
import { Terminal, wrap } from "../lib/terminal";

/** Type a recorded command, then print the start of its answer. */
function* run(terminal: Terminal, start: string[], seconds: number, rows: number): ThreadGenerator {
  const { command, answer } = agentCommand(...start);
  yield* terminal.type(command, seconds, rows);
  yield* waitFor(0.15);
  for (const line of wrap(answer, 2)) terminal.print(line);
  terminal.print([]);
}

export default makeScene2D(function* (view) {
  const reads = new Terminal("The agent's terminal", { visible: true });
  const writes = new Terminal("The agent's terminal");
  const chip = new Shot("agent-chip-working");
  const review = new Shot("review-queue");
  const accepted = new Shot("review-accept", { zoomed: { x: 610, y: 0, w: 920, h: 440 } });
  const stage = (<Node>{[reads, writes, chip, review, accepted].map((part) => part.node)}</Node>) as Node;
  yield* playScene(view, "agent", stage, [
    function* () {
      yield* waitFor(0.4);
      yield* run(reads, ["attention"], 0.4, 1);
      yield* run(reads, ["find", "10.200.200.71"], 0.5, 1);
      yield* run(reads, ["find", "svch0st"], 0.5, 1);
    },
    function* () {
      yield* writes.appear();
      yield* run(writes, ["entry", "add", "--as", "agent:claude", "--json", "--time", "2026-12-27T01:24:50.864079Z"], 1.3, 9);
      yield* run(writes, ["entry", "attach", "E-8"], 0.6, 3);
    },
    function* () {
      yield* chip.appear();
      yield* chip.zoom(0.8);
      yield* chip.outline({ x: 618, y: 11, w: 372, h: 33 }, "--agent");
    },
    function* () {
      yield* review.appear();
      yield* waitFor(0.3);
      yield* review.zoom(0.9, { x: 996, y: 150, w: 860, h: 450 });
      yield* review.outline({ x: 1008, y: 268, w: 829, h: 121 }, "--agent");
    },
    function* () {
      yield* review.zoom(0.8, { x: 0, y: 630, w: 920, h: 450 });
      yield* review.outline({ x: 142, y: 1057, w: 384, h: 15 });
      yield* waitFor(1.4);
      yield* accepted.appear();
      yield* accepted.outline({ x: 1024, y: 60, w: 126, h: 32 });
    },
  ]);
});
