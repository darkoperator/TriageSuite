import { makeProject } from "@motion-canvas/core";
import "./fonts.css";
import agent from "./scenes/agent?scene";
import install from "./scenes/install?scene";
import join from "./scenes/join?scene";
import process from "./scenes/process?scene";
import setup from "./scenes/setup?scene";
import split from "./scenes/split?scene";
import standalone from "./scenes/standalone?scene";
import title from "./scenes/title?scene";

// Text is measured when a scene is built, so the fonts come first.
await Promise.all(
  ['600 40px "Film Inter"', '400 26px "Film Mono"', '700 26px "Film Mono"'].map((font) => document.fonts.load(font)),
);

export default makeProject({
  scenes: [title, install, setup, process, split, standalone, agent, join],
});
