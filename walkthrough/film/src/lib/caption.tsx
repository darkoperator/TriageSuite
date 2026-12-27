import { Layout, Node, Rect, Txt, type View2D } from "@motion-canvas/2d";
import { all, createRef, fadeTransition, useTime, waitFor, type ThreadGenerator } from "@motion-canvas/core";
import { CAPTION_IN, CAPTION_OUT, SCENES, TRANSITION, type Scene } from "../storyboard";
import { UI_FONT, token } from "./theme";

const PATHS: Record<Scene["path"], { label: string; ink: `--${string}`; ground: `--${string}` } | undefined> = {
  both: undefined,
  standalone: { label: "ON YOUR OWN", ink: "--accent-text", ground: "--bar-idle" },
  agent: { label: "WITH AN AGENT", ink: "--agent", ground: "--agent-bg" },
};

/** The line of words under the picture, with a label for the path the scene belongs to. */
class Caption {
  private readonly text = createRef<Txt>();
  private readonly tag?: Rect;

  constructor(view: View2D, path: Scene["path"]) {
    const tag = PATHS[path];
    if (tag) {
      this.tag = (
        <Rect fill={token(tag.ground)} stroke={token(tag.ink)} lineWidth={2} radius={8} padding={[10, 18]} opacity={0}>
          <Txt text={tag.label} fill={token(tag.ink)} fontFamily={UI_FONT} fontWeight={700} fontSize={24} />
        </Rect>
      ) as Rect;
    }
    view.add(
      <Layout layout x={-920} y={468} offset={[-1, 0]} gap={28} alignItems="center">
        {this.tag}
        <Txt ref={this.text} text="" fill={token("--text")} fontFamily={UI_FONT} fontWeight={600} fontSize={46} opacity={0} />
      </Layout>,
    );
  }

  /** The label comes with the scene's first caption. */
  *show(text: string): ThreadGenerator {
    this.text().text(text);
    yield* all(this.text().opacity(1, CAPTION_IN), ...this.label(1, CAPTION_IN));
  }

  /** The label goes with the scene's last caption, so that the next scene's caption does not start on top of it. */
  *hide(last: boolean): ThreadGenerator {
    yield* all(this.text().opacity(0, CAPTION_OUT), ...(last ? this.label(0, CAPTION_OUT) : []));
  }

  private label(opacity: number, seconds: number): ThreadGenerator[] {
    return this.tag ? [this.tag.opacity(opacity, seconds)] : [];
  }
}

/**
 * Play a scene of the storyboard: one action for each of its beats, under the beat's caption. A beat always takes the
 * storyboard's time; an action that needs longer is an error, not a longer film.
 */
export function* playScene(view: View2D, id: string, stage: Node, actions: (() => ThreadGenerator)[]): ThreadGenerator {
  const scene = SCENES.find((candidate) => candidate.id === id);
  if (!scene) throw new Error(`the storyboard has no scene ${id}`);
  if (actions.length !== scene.beats.length) {
    throw new Error(`${id}: ${actions.length} actions for ${scene.beats.length} beats`);
  }
  view.fill(token("--bg"));
  view.add(stage);
  const caption = new Caption(view, scene.path);
  if (id !== SCENES[0].id) yield fadeTransition(TRANSITION);
  // Every beat is timed from the scene's start: timed one after the other, their roundings to whole frames add up.
  // Beats end on whole frames; a hundredth of a second early keeps a rounding error from adding a frame.
  let end = useTime() - 0.01;
  for (const [index, beat] of scene.beats.entries()) {
    end += beat.seconds;
    yield* all(caption.show(beat.caption), actions[index]());
    const left = end - CAPTION_OUT - useTime();
    if (left < -1e-6) throw new Error(`${id}, beat ${index + 1}: ${-left} s too long`);
    yield* waitFor(left);
    yield* caption.hide(index === scene.beats.length - 1);
  }
}
