#!/usr/bin/env node
// Render the film's frames with Motion Canvas in a headless browser. render.sh calls this; see README.md.
//
//   node render.mjs                      the whole film, as film-work/part-<n>.mp4, with parts.txt and loop.txt
//   node render.mjs --stills 12.5,31     single frames, by the film's second, as film-work/still/project/<frame>.png
//
// Several browsers render a part each. Each has a new temporary profile, which goes away with it.
import { EventEmitter } from "node:events";
import { existsSync } from "node:fs";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { availableParallelism, freemem, tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import puppeteer from "puppeteer-core";
import { createServer } from "vite";
import { failOnPageErrors } from "./page-errors.mjs";
import { split } from "./parts.mjs";

// Motion Canvas's plugins load Vite's CommonJS build, which warns on every start.
process.env.VITE_CJS_IGNORE_WARNING = "1";

// Every browser and server adds exit listeners; ten of them pass the default limit.
EventEmitter.defaultMaxListeners = 40;

const FPS = 30;
const temp = join(tmpdir(), `walkthrough-film-${process.pid}`);
// Motion Canvas keeps its editor's settings in the home folder: give it another one. The browser gets the real one back.
const environment = { ...process.env };
process.env.HOME = process.env.USERPROFILE = temp;

const here = fileURLToPath(new URL(".", import.meta.url));
const work = fileURLToPath(new URL("../../target/walkthrough/film-work/", import.meta.url));

const browserPath = [
  process.env.FILM_BROWSER,
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "C:/Program Files/Microsoft/Edge/Application/msedge.exe",
  "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
  "/usr/bin/microsoft-edge",
].find((path) => path && existsSync(path));
if (!browserPath) throw new Error("no Microsoft Edge; set FILM_BROWSER to a Chromium browser");

/** Open the film's page in a browser of its own, and close everything after `use`. */
async function withPage(index, use) {
  // The exporter answers every page of its server, so each page needs a server too.
  const server = await createServer({
    root: here,
    configFile: join(here, "vite.config.ts"),
    cacheDir: join(temp, String(index)),
    logLevel: "error",
    clearScreen: false,
    server: { port: 9100 + index, watch: null },
  });
  let browser;
  try {
    await server.listen();
    browser = await puppeteer.launch({
      executablePath: browserPath,
      headless: true,
      env: environment,
      protocolTimeout: 1_800_000,
    });
    const page = await browser.newPage();
    await failOnPageErrors(page, async () => {
      await page.goto(new URL("render.html", server.resolvedUrls.local[0]).href);
      await page.waitForFunction(() => window.film, { timeout: 60_000 });
      return use(page);
    });
  } finally {
    await browser?.close();
    await server.close();
  }
}

/** Render every part at once; an error is thrown only when all browsers are closed. */
async function together(parts, use) {
  const results = await Promise.allSettled(parts.map((part, i) => withPage(i, (page) => use(page, part, i))));
  const errors = new Set(results.filter((r) => r.status === "rejected").map((r) => r.reason.message));
  if (errors.size) throw new Error([...errors].join("\n"));
}

/** The storyboard, loaded as Vite loads it for the film. */
async function storyboard() {
  const server = await createServer({
    root: here,
    configFile: false,
    logLevel: "error",
    server: { middlewareMode: true, watch: null },
    optimizeDeps: { noDiscovery: true },
  });
  try {
    return await server.ssrLoadModule("/src/storyboard.ts");
  } finally {
    await server.close();
  }
}

/** As many parts as the computer has room for: a browser and its encoder need about 2 GB. */
const workers = Math.max(1, Math.min(10, Math.floor(availableParallelism() / 3), Math.floor(freemem() / 2 ** 31)));

const { SCENES, LOOP, TRANSITION, sceneStart } = await storyboard();
const frames = Math.round(SCENES.reduce((total, scene) => total + scene.seconds, 0) * FPS);
await mkdir(work, { recursive: true });
let failed;
try {
  if (process.argv[2] === "--stills") {
    const wanted = process.argv[3].split(",").map((second) => Math.min(frames - 1, Math.round(Number(second) * FPS)));
    const parts = split(wanted.length, workers, []).map(([first, last]) => wanted.slice(first, last + 1));
    await together(parts, (page, part) => page.evaluate((...args) => window.film.stills(...args), part, frames));
  } else {
    const transitions = SCENES.slice(1).map(({ id }) => {
      const first = Math.round(sceneStart(id) * FPS);
      return [first, first + Math.ceil(TRANSITION * FPS)];
    });
    const parts = split(frames, workers, transitions);
    const name = (i) => `part-${String(i).padStart(2, "0")}`;
    await together(parts, (page, [first, last], i) =>
      page.evaluate((...range) => window.film.part(...range), name(i), first, last, frames),
    );
    await writeFile(join(work, "parts.txt"), parts.map((_, i) => `file '${name(i)}.mp4'\n`).join(""));
    // One line for each piece of the README loop: its start in the film and its length, in seconds.
    await writeFile(
      join(work, "loop.txt"),
      LOOP.map(({ scene, from, seconds }) => `${(sceneStart(scene) + from).toFixed(3)} ${seconds}\n`).join(""),
    );
  }
} catch (error) {
  failed = error;
} finally {
  await rm(temp, { recursive: true, force: true });
}
if (failed) {
  console.error(`render: ${failed.message}`);
  process.exit(1);
}
