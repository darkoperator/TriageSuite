// Start the real `oxidelens` and read its replies.
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

/** The release build in this repository, unless OXIDELENS_BIN names another. */
export const OXIDELENS_BIN =
  process.env.OXIDELENS_BIN ||
  fileURLToPath(new URL(`../../oxidelens/target/release/oxidelens${process.platform === "win32" ? ".exe" : ""}`, import.meta.url));

/**
 * Run one command on a case as `actor` and return its reply. Throws when the
 * command fails. The actor is always given: without one, OxideLens records the
 * name of the computer's user.
 */
export function oxidelens(casePath, actor, argv) {
  const child = spawnSync(OXIDELENS_BIN, ["--case", casePath, "--as", actor, "--json", ...argv], {
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  });
  if (child.error) throw child.error;
  if (child.status !== 0) {
    throw new Error(`oxidelens ${argv.join(" ")}: exit ${child.status}\n${child.stdout}${child.stderr}`);
  }
  return JSON.parse(child.stdout);
}

/** What a reply holds between its untrusted markers. */
export function unwrap(untrusted) {
  return JSON.parse(untrusted.split("\n").slice(1, -1).join("\n"));
}
