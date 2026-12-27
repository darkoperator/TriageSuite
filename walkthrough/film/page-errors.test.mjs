// An error the page raises at any time fails the render, also when the renderer itself reports none.
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { failOnPageErrors } from "./page-errors.mjs";

test("an error raised while the page renders fails the render", async () => {
  const page = new EventEmitter();
  const render = async () => {
    await setImmediate();
    page.emit("pageerror", new Error("raised while rendering"));
    await setImmediate();
    return [];
  };
  await assert.rejects(failOnPageErrors(page, render), /raised while rendering/);
});

test("the page's errors come with the ones the renderer returns or throws", async () => {
  for (const end of [async () => ["from the renderer"], () => Promise.reject(new Error("from the renderer"))]) {
    const page = new EventEmitter();
    const render = () => {
      page.emit("pageerror", new Error("from the page"));
      return end();
    };
    await assert.rejects(failOnPageErrors(page, render), /from the page[^]*from the renderer/);
  }
});

test("a render without errors passes", async () => {
  await failOnPageErrors(new EventEmitter(), async () => []);
});
