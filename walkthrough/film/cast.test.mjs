// A recording's events hold whatever the program's output pipe delivered, which need not be whole lines.
import assert from "node:assert/strict";
import test from "node:test";
import { importTs } from "./load-ts.mjs";

const { readCast, statusLine } = await importTs(new URL("src/lib/cast.ts", import.meta.url));

/** A recording that prints each text one second after the one before. */
const cast = (...texts) =>
  [{ version: 2, width: 120, height: 30 }, ...texts.map((text, i) => [i + 1, "o", text])]
    .map((event) => `${JSON.stringify(event)}\n`)
    .join("");

test("whole lines keep the time of their event, and empty lines are left out", () => {
  assert.deepEqual(readCast(cast("one\r\n\r\ntwo\r\n", "three\r\n")), [
    { at: 1, text: "one" },
    { at: 1, text: "two" },
    { at: 2, text: "three" },
  ]);
});

test("a line split over events is one line, printed when it is complete", () => {
  assert.deepEqual(readCast(cast("✔", " Tool", " complete\r\nnext\r\n")), [
    { at: 3, text: "✔ Tool complete" },
    { at: 3, text: "next" },
  ]);
});

test("a line end split between two events ends one line", () => {
  assert.deepEqual(readCast(cast("one\r", "\ntwo\r\n")), [
    { at: 2, text: "one" },
    { at: 2, text: "two" },
  ]);
  // record.mjs adds a carriage return to a line feed that starts a chunk.
  assert.deepEqual(readCast(cast("one\r", "\r\ntwo\r\n")), [
    { at: 2, text: "one" },
    { at: 2, text: "two" },
  ]);
});

test("a last line without a line end is kept", () => {
  assert.deepEqual(readCast(cast("one\r\ntw", "o")), [
    { at: 1, text: "one" },
    { at: 2, text: "two" },
  ]);
});

test("events that are not output are left out", () => {
  const input = `${JSON.stringify([1.5, "i", "typed\r\n"])}\n`;
  assert.deepEqual(readCast(cast("one\r\n") + input), [{ at: 1, text: "one" }]);
});

test("a line of a tool has a mark, a name and the rest", () => {
  assert.deepEqual(statusLine("✘ RETriage 4 failed"), { mark: "✘", name: "RETriage", rest: " 4 failed" });
  assert.deepEqual(statusLine("✔ Done"), { mark: "✔", name: "Done", rest: "" });
});

test("any other line has none, also one with a mark", () => {
  for (const text of ["✔", "✘ ", "✔  two spaces", "✘joined", "Host WEB01", ""]) assert.equal(statusLine(text), undefined);
});
