import { Circle, Img, Line, Node, Rect } from "@motion-canvas/2d";
import {
  all,
  createRef,
  createSignal,
  easeInOutCubic,
  easeOutCubic,
  type SimpleSignal,
  type ThreadGenerator,
} from "@motion-canvas/core";
import shots from "../../../screens/shots.json";
import { STAGE, token } from "./theme";

/** A rectangle in the screenshot's own pixels, from its top left corner. */
export interface Box {
  x: number;
  y: number;
  w: number;
  h: number;
}

const FILES = import.meta.glob<string>("@repo/target/walkthrough/shots/*.png", {
  eager: true,
  query: "?url",
  import: "default",
});
const WIDTH = 1920;
const HEIGHT = 1080;
/** Beyond this the screenshot's text gets soft. */
const MAX_ZOOM = 2;

interface Camera {
  x: number;
  y: number;
  zoom: number;
}

/** The camera that shows `box` as large as it fits, without leaving the picture on a side it can fill. */
function cameraFor(box: Box): Camera {
  const zoom = Math.min(MAX_ZOOM, (STAGE.width / box.w) * 0.98, (STAGE.height / box.h) * 0.98);
  const axis = (middle: number, size: number, stage: number) => {
    const half = stage / zoom / 2;
    return half * 2 >= size ? size / 2 : Math.min(Math.max(middle, half), size - half);
  };
  return {
    x: axis(box.x + box.w / 2, WIDTH, STAGE.width),
    y: axis(box.y + box.h / 2, HEIGHT, STAGE.height),
    zoom,
  };
}

const WHOLE = cameraFor({ x: 0, y: 0, w: WIDTH, h: HEIGHT });

/** A screenshot in the stage: it zooms to a part, draws a box around what matters, and has a cursor. */
export class Shot {
  readonly node: Node;
  private readonly focusBox: Box;
  private readonly frame = createRef<Rect>();
  private readonly world = createRef<Node>();
  private readonly cursor = createRef<Node>();
  private readonly ring = createRef<Circle>();
  private readonly camera: { [key in keyof Camera]: SimpleSignal<number> };

  constructor(id: string, { visible = false, zoomed }: { visible?: boolean; zoomed?: boolean | Box } = {}) {
    const shot = shots.find((candidate) => candidate.id === id);
    const src = Object.entries(FILES).find(([path]) => path.endsWith(`/${id}.png`))?.[1];
    if (!shot || !src) throw new Error(`no screenshot ${id}`);
    this.focusBox = shot.focus;
    const start = zoomed ? cameraFor(zoomed === true ? shot.focus : zoomed) : WHOLE;
    this.camera = { x: createSignal(start.x), y: createSignal(start.y), zoom: createSignal(start.zoom) };
    const { x, y, zoom } = this.camera;
    this.node = (
      <Rect
        ref={this.frame}
        {...STAGE}
        radius={14}
        clip
        fill={token("--surface")}
        opacity={visible ? 1 : 0}
      >
        <Node ref={this.world} scale={zoom} x={() => (WIDTH / 2 - x()) * zoom()} y={() => (HEIGHT / 2 - y()) * zoom()}>
          <Img src={src} width={WIDTH} height={HEIGHT} />
          <Node ref={this.cursor} opacity={0} zIndex={2} scale={() => 1.7 / zoom()}>
            <Circle ref={this.ring} stroke={token("--accent")} lineWidth={4} size={10} opacity={0} />
            <Line
              points={[[0, 0], [0, 23], [5.5, 18], [9.5, 27], [13.5, 25.2], [9.6, 16.5], [17, 16.5]]}
              closed
              fill="#ffffff"
              stroke="#0b0e12"
              lineWidth={2}
              lineJoin="round"
            />
          </Node>
        </Node>
        <Rect width={STAGE.width} height={STAGE.height} radius={14} stroke={token("--line-strong")} lineWidth={3} />
      </Rect>
    ) as Node;
  }

  *appear(seconds = 0.35): ThreadGenerator {
    yield* this.frame().opacity(1, seconds);
  }

  /** Move to a part of the screenshot; without a box, to the focus of shots.json. The move ends still. */
  *zoom(seconds: number, box: Box = this.focusBox): ThreadGenerator {
    const to = cameraFor(box);
    yield* all(
      this.camera.x(to.x, seconds, easeInOutCubic),
      this.camera.y(to.y, seconds, easeInOutCubic),
      this.camera.zoom(to.zoom, seconds, easeInOutCubic),
    );
  }

  /** Draw a box around a part. Colours have OxideLens's meanings, so the agent's purple is only for the agent. */
  *outline(box: Box, color: `--${string}` = "--accent"): ThreadGenerator {
    const rect = createRef<Rect>();
    const pad = 6;
    this.world().add(
      <Rect
        ref={rect}
        x={box.x + box.w / 2 - WIDTH / 2}
        y={box.y + box.h / 2 - HEIGHT / 2}
        width={box.w + 2 * pad}
        height={box.h + 2 * pad}
        radius={6}
        stroke={token(color)}
        lineWidth={() => 4 / this.camera.zoom()}
        end={0}
      />,
    );
    yield* rect().end(1, 0.45, easeInOutCubic);
  }

  /** Bring the cursor from one point to another, and click. */
  *click(from: [number, number], to: [number, number], seconds = 0.8): ThreadGenerator {
    const local = ([x, y]: [number, number]): [number, number] => [x - WIDTH / 2, y - HEIGHT / 2];
    this.cursor().position(local(from));
    yield* all(this.cursor().opacity(1, 0.2), this.cursor().position(local(to), seconds, easeInOutCubic));
    this.ring().size(10).opacity(1);
    yield* all(this.ring().size(60, 0.4, easeOutCubic), this.ring().opacity(0, 0.4));
  }
}
