#!/usr/bin/env node
// Check that the screenshots are the ones the manifest asks for.
//
//   node check-shots.mjs [<shots.json> <steps.json> <root>]
//
// Without arguments it reads this folder's shots.json, ../case/steps.json and
// the shots in this repository; the manifest's "file" is relative to <root>.
// Every shot must exist, be a 1920x1080 PNG, and have a sidecar <id>.json beside
// it whose step is the manifest's and whose case_fingerprint is the one in the
// steps file. That file is steps.json, unless the shot's "steps" names another
// one in the same folder.
//
// Two values of "step" are not in a steps file, and their fingerprint must be
// null: "installer", which shows no case, and "new", a new and empty case.
//
// Prints one line per problem. Exit codes: 0 all good; 1 a problem, or a file
// that cannot be read.
import { closeSync, openSync, readFileSync, readSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const WIDTH = 1920;
const HEIGHT = 1080;
const PNG_SIGNATURE = "89504e470d0a1a0a";
/** States without evidence, so without a fingerprint. */
const WITHOUT_EVIDENCE = ["installer", "new"];

const here = (name) => fileURLToPath(new URL(name, import.meta.url));
const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));

/** Width and height from the PNG's IHDR chunk, which always comes first; undefined for another kind of file. */
function pngSize(path) {
  const header = Buffer.alloc(24);
  const file = openSync(path, "r");
  try {
    readSync(file, header, 0, header.length, 0);
  } finally {
    closeSync(file);
  }
  if (header.toString("hex", 0, 8) !== PNG_SIGNATURE || header.toString("latin1", 12, 16) !== "IHDR") return undefined;
  return { width: header.readUInt32BE(16), height: header.readUInt32BE(20) };
}

function insidePicture({ x, y, w, h } = {}) {
  return [x, y, w, h].every(Number.isInteger) && x >= 0 && y >= 0 && w > 0 && h > 0 && x + w <= WIDTH && y + h <= HEIGHT;
}

/** What is wrong with one shot. */
function* problems(shot, stepsPath, root) {
  let expected = null;
  if (!WITHOUT_EVIDENCE.includes(shot.step)) {
    const path = shot.steps ? join(dirname(stepsPath), shot.steps) : stepsPath;
    try {
      const session = readJson(path);
      expected = session.fingerprint;
      if (!session.steps.some((step) => step.id === shot.step)) yield `no step ${shot.step} in ${basename(path)}`;
    } catch (error) {
      yield `cannot read the steps: ${error.message}`;
    }
  }
  if (!insidePicture(shot.focus)) yield `focus is not a rectangle inside ${WIDTH}x${HEIGHT}`;

  try {
    const size = pngSize(join(root, shot.file));
    if (!size) yield `${shot.file} is not a PNG`;
    else if (size.width !== WIDTH || size.height !== HEIGHT) {
      yield `${shot.file} is ${size.width}x${size.height}, not ${WIDTH}x${HEIGHT}`;
    }
  } catch (error) {
    yield `cannot read the shot: ${error.message}`;
  }

  try {
    const taken = readJson(join(root, shot.file.replace(/\.png$/, ".json")));
    if (taken.step !== shot.step) yield `taken at step ${taken.step}, the manifest says ${shot.step}`;
    if (taken.case_fingerprint !== expected) yield `case fingerprint is ${taken.case_fingerprint}, not ${expected}`;
    if (Number.isNaN(Date.parse(taken.taken_at))) yield `taken_at is not a time: ${taken.taken_at}`;
  } catch (error) {
    yield `cannot read the sidecar: ${error.message}`;
  }
}

const [manifestPath = here("shots.json"), stepsPath = here("../case/steps.json"), root = here("../..")] = process.argv.slice(2);
const manifest = readJson(manifestPath);
const found = [];
const ids = new Set();
for (const shot of manifest) {
  if (ids.has(shot.id)) found.push(`${shot.id}: listed twice`);
  ids.add(shot.id);
  for (const problem of problems(shot, stepsPath, root)) found.push(`${shot.id}: ${problem}`);
}
if (found.length > 0) {
  console.error(found.join("\n"));
  process.exit(1);
}
console.log(`${manifest.length} shots, all good`);
