// The storyboard's timing, captions and shots, checked without rendering:
//
//   node --test "walkthrough/film/*.test.mjs"
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import test from "node:test";

// Node prints an ExperimentalWarning for stripTypeScriptTypes; it says nothing about the film.
process.removeAllListeners("warning");

const here = new URL("./", import.meta.url);
const source = stripTypeScriptTypes(readFileSync(new URL("src/storyboard.ts", here), "utf8"));
const { SCENES, LOOP, CAPTION_IN, CAPTION_OUT, sceneStart } = await import(
  `data:text/javascript;base64,${Buffer.from(source).toString("base64")}`
);
const shots = JSON.parse(readFileSync(new URL("../screens/shots.json", here), "utf8"));

const scene = (id) => SCENES.find((s) => s.id === id);
const sum = (items) => items.reduce((total, item) => total + item.seconds, 0);
const beats = SCENES.flatMap((s) => s.beats.map((beat) => ({ scene: s.id, ...beat })));

test("the film lasts 115 to 125 seconds", () => {
  const total = sum(SCENES);
  assert.ok(total >= 115 && total <= 125, `${total} s`);
});

test("the scenes come in the storyboard's order", () => {
  assert.deepEqual(
    SCENES.map((s) => s.id),
    ["title", "install", "setup", "process", "split", "standalone", "agent", "join"],
  );
});

test("the two paths have their share of the film", () => {
  assert.ok(scene("standalone").seconds >= 30 && scene("standalone").seconds <= 36);
  assert.ok(scene("agent").seconds >= 20 && scene("agent").seconds <= 24);
  assert.deepEqual(
    SCENES.filter((s) => s.path !== "both").map((s) => [s.id, s.path]),
    [["standalone", "standalone"], ["agent", "agent"]],
  );
});

test("a scene's beats fill it exactly", () => {
  for (const s of SCENES) assert.ok(Math.abs(sum(s.beats) - s.seconds) < 1e-9, `${s.id}: ${sum(s.beats)} s`);
});

test("every shot a scene uses is in shots.json", () => {
  const known = new Set(shots.map((shot) => shot.id));
  for (const beat of beats) {
    for (const id of beat.shots ?? []) assert.ok(known.has(id), `${beat.scene}: ${id}`);
  }
});

test("the standalone part ends on its own timeline, and the join shows the agent path's", () => {
  assert.deepEqual(scene("standalone").beats.at(-1).shots, ["timeline-standalone"]);
  assert.ok(scene("join").beats.some((beat) => beat.shots?.includes("timeline-final")));
});

test("every caption is at most 70 characters", () => {
  for (const { scene: id, caption } of [...beats, ...SCENES.map((s) => ({ scene: s.id, caption: s.caption }))]) {
    assert.ok(caption.length > 0 && caption.length <= 70, `${id}: ${caption.length}: ${caption}`);
  }
});

test("every caption is fully on screen for at least 2.5 seconds", () => {
  for (const beat of beats) {
    const still = beat.seconds - CAPTION_IN - CAPTION_OUT;
    assert.ok(still >= 2.5 - 1e-9, `${beat.scene}: ${still} s: ${beat.caption}`);
  }
});

test("nobody has to read a caption faster than 3 words a second", () => {
  for (const beat of beats) {
    const words = beat.caption.split(/\s+/).length;
    const rate = words / (beat.seconds - CAPTION_IN - CAPTION_OUT);
    assert.ok(rate <= 3, `${beat.scene}: ${rate.toFixed(2)} words/s: ${beat.caption}`);
  }
});

test("the README loop is about 10 seconds, cut from inside single scenes", () => {
  assert.ok(sum(LOOP) >= 9 && sum(LOOP) <= 11, `${sum(LOOP)} s`);
  assert.deepEqual(LOOP.map((part) => part.scene), ["install", "process", "standalone"]);
  for (const part of LOOP) {
    assert.ok(part.from >= 0 && part.from + part.seconds <= scene(part.scene).seconds + 1e-9, part.scene);
  }
  assert.equal(sceneStart("install"), scene("title").seconds);
});
