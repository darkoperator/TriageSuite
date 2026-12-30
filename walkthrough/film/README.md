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
npm test                            # timing, captions, reading a recording, and render.sh's checks
npm run typecheck
node render.mjs --stills 12.5,31    # frames at these seconds, in target/walkthrough/film-work/still/project
npm run edit                        # Motion Canvas's editor, on 127.0.0.1
```

A beat always takes the time the storyboard gives it. If what moves in it needs longer, the render stops with an error.

## Packages and licences

All versions are exact. Motion Canvas and Vite are MIT; puppeteer-core, which only drives the browser and downloads
none, and TypeScript are Apache-2.0. The fonts, Inter and JetBrains Mono, are under the SIL Open Font License 1.1. The
ffmpeg and ffprobe programs that `@motion-canvas/ffmpeg` brings are GPL; they run here and are never committed.

### Known holes

Motion Canvas 3.17.2 needs Vite 4 or 5, for which `npm audit` lists the advisories below without a fix. The server
listens on 127.0.0.1 only, serves only this repository, and runs only while you render or edit. That keeps other
computers out, but not a web page in your own browser, which can send requests to 127.0.0.1.

**So open no other websites while you render or edit**, above all on Windows, where three of the advisories apply.

As of 2026-12-27, for vite 5.4.21 and esbuild 0.21.5. The conditions are those the advisories give.

| Advisory | Package | Severity | Condition | Here |
|---|---|---|---|---|
| [GHSA-p4f5-76q4-ffq7](https://github.com/advisories/GHSA-p4f5-76q4-ffq7) | vite | critical | The server is exposed to the network. It then runs code from a request. | No: 127.0.0.1 only. |
| [GHSA-587h-7wmj-h5pm](https://github.com/advisories/GHSA-587h-7wmj-h5pm) | vite | high | Windows. A crafted path passes the check that a file exists before the editor is started; with the next one this can run a command. | **Yes, on Windows:** Vite's `/__open-in-editor` is on. |
| [GHSA-698v-4r3x-3vcv](https://github.com/advisories/GHSA-698v-4r3x-3vcv) | vite | moderate | Windows, and a file with a crafted name, which the one above makes unnecessary. `%` reaches `cmd` unescaped. | **Yes, on Windows**, with the one above. |
| [GHSA-v6wh-96g9-6wx3](https://github.com/advisories/GHSA-v6wh-96g9-6wx3) | vite | moderate | Windows with NTLM on, and a visit to the attacker's website while the server runs. It gives away the NTLMv2 hash of your password. | **Yes, on Windows.** |
| [GHSA-r825-w8mm-5pxw](https://github.com/advisories/GHSA-r825-w8mm-5pxw) | vite | moderate | WSL, one of Vim, Emacs or Notepad++, and a file whose name starts with `+` or `-` in the working folder. | No, unless you work in WSL with such an editor and such a file. |
| [GHSA-4w7w-66w2-5vf9](https://github.com/advisories/GHSA-4w7w-66w2-5vf9) | vite | moderate | The server is exposed to the network, and there are sensitive `.map` files at a known path. | No: 127.0.0.1 only. |
| [GHSA-fx2h-pf6j-xcff](https://github.com/advisories/GHSA-fx2h-pf6j-xcff) | vite | moderate | The server is exposed to the network, and sensitive files are in the folders it serves, on Windows or NTFS. | No: 127.0.0.1 only. |
| [GHSA-rq7h-c2jc-7f22](https://github.com/advisories/GHSA-rq7h-c2jc-7f22) | vite | moderate | The server is exposed to the network, is not on Windows, and an imported file's path is also that of a system file. | No: 127.0.0.1 only. |
| [GHSA-9jrq-w75r-8gcw](https://github.com/advisories/GHSA-9jrq-w75r-8gcw) | vite | low | A program passes the browser's address unchanged to `transformIndexHtml`. | No: neither `render.mjs` nor Motion Canvas calls it. |
| [GHSA-67mh-4wv8-2f99](https://github.com/advisories/GHSA-67mh-4wv8-2f99) | esbuild | moderate | esbuild's own development server runs. | No: Vite uses esbuild only to convert code. |

The audit counts four packages, because it also lists `@motion-canvas/vite-plugin` and `@motion-canvas/ffmpeg`, which
depend on Vite.
