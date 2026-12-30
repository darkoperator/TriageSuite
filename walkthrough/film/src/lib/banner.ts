// The banner TriageSuite prints when a run starts, read from its source: the same words, characters and colours.
import cargo from "@repo/Cargo.toml?raw";
import source from "@repo/crates/triage-orchestrator/src/progress_ui.rs?raw";
import type { Run } from "./terminal";
import { token } from "./theme";

/** The banner's colours of the 256-colour palette. */
const PALETTE: Record<string, string> = {
  CYAN: "#00ffff",
  BLUE: "#00afff",
  DARK_GRAY: "#6c6c6c",
  LIGHT_GRAY: "#bcbcbc",
  RED: "#ff0000",
  AMBER: "#ffaf00",
  GREEN: "#00ff00",
};

export function banner(): Run[][] {
  const version = /^version = "([^"]+)"/m.exec(cargo)?.[1];
  const table = /let lines: \[&\[BannerSeg\]; (\d+)\] = \[([\s\S]*?)\n {4}\];/.exec(source);
  if (!version || !table) throw new Error("the banner's source has changed");
  const rows = table[2].split("\n").filter((row) => row.includes("&["));
  if (rows.length !== Number(table[1])) throw new Error(`the banner has ${rows.length} of ${table[1]} lines`);
  return rows.map((row) =>
    [...row.matchAll(/\((?:None|Some\((\w+)\)), (true|false), (?:"((?:[^"\\]|\\.)*)"|ENGINE_VERSION)\)/g)].map(
      ([, color, bold, text]) => ({
        text: text === undefined ? `DFIR Core v${version}` : text.replaceAll("\\\\", "\\"),
        color: color ? PALETTE[color] : token("--text"),
        bold: bold === "true",
      }),
    ),
  );
}
