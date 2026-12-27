import ffmpeg from "@motion-canvas/ffmpeg";
import motionCanvas from "@motion-canvas/vite-plugin";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

// Both plugins are CommonJS: in a config file the default import can be the module itself.
const unwrap = <T>(module: T): T => (module as { default?: T }).default ?? module;
const at = (path: string) => fileURLToPath(new URL(path, import.meta.url));

export default defineConfig({
  root: at("."),
  resolve: { alias: { "@repo": at("../..") } },
  plugins: [
    unwrap(motionCanvas)({
      project: at("src/project.ts").replaceAll("\\", "/"),
      output: at("../../target/walkthrough/film-work"),
    }),
    unwrap(ffmpeg)(),
  ],
  // Vite 5's development server has known holes for whoever can reach it: this computer only, and only this repository.
  server: { host: "127.0.0.1", fs: { allow: [at("../..")] } },
});
