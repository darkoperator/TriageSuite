# The walkthrough film

A silent film of two minutes, 1920x1080 at 30 frames a second, and a 10-second loop for the README. It is made with
[Motion Canvas](https://motioncanvas.io) from real material: the screenshots of `walkthrough/screens`, the terminal
recording of the demo run, and the agent's recorded commands in `walkthrough/case/agent-terminal.json`.

| File | What it is |
|---|---|
| `src/storyboard.ts` | Every scene's length, captions and screenshots, and the pieces of the loop. Start here to change the film. |
| `src/scenes/` | What moves in each scene. |
| `src/lib/` | A screenshot with zoom, outline and cursor; the terminal; the caption; the banner; OxideLens's colours. |
| `render.sh` | Renders the film and the loop, and checks both. |
| `render.mjs` | The part of it that runs Motion Canvas in headless browsers. |
| `parts.mjs` | How the frames are shared out: no part starts inside a scene transition, which would render it from black. |
| `page-errors.mjs` | Fails the render if the page throws at any time during it. |

## Render it

You need Node 22, Bash, and Microsoft Edge (or set `FILM_BROWSER` to another Chromium browser), and:

- the 20 screenshots in `target/walkthrough/shots`, made with `walkthrough/screens/RUNBOOK.md`;
- `run.cast`, the recording that `walkthrough/case/build-case.sh` leaves in its work folder.

```bash
(cd walkthrough/film && npm ci)
bash walkthrough/film/render.sh C:/Walkthrough/replay/run.cast
```

The recording is copied to `target/walkthrough/film-input`, so later renders need no argument. The results are:

- `target/walkthrough/walkthrough.mp4`, which is not committed;
- `docs/media/walkthrough-loop.gif`, which is.

The script fails if the film is not 115 to 125 seconds long, or the loop is over 8 MB or not as long as its pieces. The
render fails if the scenes do not take exactly the storyboard's time. To check the first two limits without
rendering: `bash walkthrough/film/render.sh --check <mp4> <gif>`.

## Work on it

```bash
cd walkthrough/film
npm test                            # timing, captions, and render.sh's checks
npm run typecheck
node render.mjs --stills 12.5,31    # frames at these seconds, in target/walkthrough/film-work/still/project
npm run edit                        # Motion Canvas's editor, on 127.0.0.1
```

A beat always takes the time the storyboard gives it. If what moves in it needs longer, the render stops with an error.

## Packages and licences

All versions are exact. Motion Canvas and Vite are MIT; puppeteer-core, which only drives the browser and downloads
none, and TypeScript are Apache-2.0. The fonts, Inter and JetBrains Mono, are under the SIL Open Font License 1.1. The
ffmpeg and ffprobe programs that `@motion-canvas/ffmpeg` brings are GPL; they run here and are never committed.

Motion Canvas 3.17.2 needs Vite 4 or 5, for which `npm audit` lists holes in the development server without a fix. The
server listens on 127.0.0.1 only, serves only this repository, and runs only while you render or edit.
