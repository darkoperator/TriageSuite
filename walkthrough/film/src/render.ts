// The page render.mjs opens: it renders frames without Motion Canvas's editor. Frame numbers are of the whole film.
import { LogLevel, Renderer, RendererResult, Vector2 } from "@motion-canvas/core";
import project from "./project?project";

const FPS = 30;
const errors: string[] = [];
project.logger.onLogged.subscribe(({ level, message, stack }) => {
  if (level === LogLevel.Error || level === LogLevel.Warn) errors.push(`${message}\n${stack ?? ""}`);
});

const settings = {
  name: "film",
  range: [0, Infinity] as [number, number],
  fps: FPS,
  size: new Vector2(1920, 1080),
  resolutionScale: 1,
  colorSpace: "srgb" as const,
  background: null as null,
  exporter: { name: "@motion-canvas/ffmpeg", options: { fastStart: false, includeAudio: false } },
};
/** Seconds that Motion Canvas, which rounds up, turns into exactly this frame. */
const seconds = (frame: number) => Math.max(0, (frame - 0.01) / FPS);

function checkLength(renderer: Renderer, total: number) {
  const { duration } = renderer["playback"];
  if (duration !== total) errors.push(`the scenes take ${duration} frames, the storyboard ${total}`);
}

const api = {
  /**
   * Render the frames from `first` to `last`, both included, into film-work/<name>.mp4. `total` is the number of frames
   * the storyboard gives the film; scenes that take another time are an error.
   */
  async part(name: string, first: number, last: number, total: number): Promise<string[]> {
    const renderer = new Renderer(project);
    let result: RendererResult | undefined;
    renderer.onFinished.subscribe((value) => (result = value));
    await renderer.render({ ...settings, name, range: [seconds(first), seconds(last)] });
    checkLength(renderer, total);
    if (result !== RendererResult.Success) errors.push(`${name}: not rendered`);
    return errors;
  },
  /** Write single frames as PNG files, to look at. */
  async stills(frames: number[], total: number): Promise<string[]> {
    const renderer = new Renderer(project);
    for (const frame of frames) await renderer.renderFrame(settings, seconds(frame));
    await renderer["playback"].recalculate();
    checkLength(renderer, total);
    return errors;
  },
};

declare global {
  interface Window {
    film?: typeof api;
  }
}
window.film = api;
