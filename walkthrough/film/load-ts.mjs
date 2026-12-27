// Imports a TypeScript file that has no imports of its own, for the tests.
import { readFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";

/** Remove the types. Only Node's warning that this is experimental is silenced; it says nothing about the film. */
function withoutTypes(source) {
  const emitWarning = process.emitWarning;
  process.emitWarning = (warning, ...rest) => {
    if (rest[0] === "ExperimentalWarning" && String(warning).startsWith("stripTypeScriptTypes ")) return;
    emitWarning.call(process, warning, ...rest);
  };
  try {
    return stripTypeScriptTypes(source);
  } finally {
    process.emitWarning = emitWarning;
  }
}

export function importTs(url) {
  const source = withoutTypes(readFileSync(url, "utf8"));
  return import(`data:text/javascript;base64,${Buffer.from(source).toString("base64")}`);
}
