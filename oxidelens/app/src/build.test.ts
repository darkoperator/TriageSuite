// @vitest-environment node
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { build, type Rolldown } from "vite";
import { afterAll, describe, expect, it } from "vitest";

// What `npm run build` emits, built here by Vite's own API from the same config into a folder of the test's own, and
// read through the manifest the config asks for: every JS chunk under Vite's 500 kB warning, and CodeMirror in a chunk
// the window reaches only through the SQL tab's `import()`.
const appDir = fileURLToPath(new URL("..", import.meta.url));
const outDir = mkdtempSync(join(tmpdir(), "oxl-build-"));
afterAll(() => rmSync(outDir, { recursive: true, force: true }));

/** Vite's chunk size warning: 500 kB, in its units of 1,000 bytes. */
const CHUNK_LIMIT = 500 * 1000;

interface ManifestChunk {
  file: string;
  src?: string;
  isEntry?: boolean;
  isDynamicEntry?: boolean;
  imports?: string[];
  dynamicImports?: string[];
}

async function built() {
  const result = await build({ root: appDir, configFile: join(appDir, "vite.config.ts"), logLevel: "silent", build: { outDir } });
  const outputs = (Array.isArray(result) ? result : [result]) as Rolldown.RolldownOutput[];
  const chunks = outputs.flatMap((o) => o.output).filter((c): c is Rolldown.OutputChunk => c.type === "chunk");
  const manifest = JSON.parse(readFileSync(join(outDir, ".vite", "manifest.json"), "utf8")) as Record<string, ManifestChunk>;
  return { chunks, manifest };
}

/** The manifest keys `from` loads before it runs: its static imports, and theirs. */
function staticClosure(manifest: Record<string, ManifestChunk>, from: string): Set<string> {
  const seen = new Set<string>([from]);
  const todo = [from];
  for (let key = todo.pop(); key !== undefined; key = todo.pop()) {
    for (const next of manifest[key]?.imports ?? []) {
      if (!seen.has(next)) {
        seen.add(next);
        todo.push(next);
      }
    }
  }
  return seen;
}

describe("the build", () => {
  it("the_sql_editor_is_its_own_chunk", async () => {
    const { chunks, manifest } = await built();
    // Every JS chunk is under the warning.
    const files = Object.values(manifest).map((m) => m.file).filter((f) => f.endsWith(".js"));
    expect(files.length).toBeGreaterThan(1);
    for (const file of files) {
      expect(readFileSync(join(outDir, file)).length, file).toBeLessThanOrEqual(CHUNK_LIMIT);
    }

    // CodeMirror is in the SQL tab's chunk, and only there.
    const holdsCodeMirror = chunks.filter((c) => c.moduleIds.some((id) => /[\\/]node_modules[\\/]@codemirror[\\/]/.test(id)));
    expect(holdsCodeMirror.map((c) => c.fileName)).toHaveLength(1);
    const sqlKey = "src/sql/SqlTab.tsx";
    const sql = manifest[sqlKey];
    expect(sql, "the SQL tab is a chunk of its own").toBeDefined();
    expect(sql.isDynamicEntry).toBe(true);
    expect(holdsCodeMirror[0].fileName).toBe(sql.file);

    // The window loads it only by the `import()`: no chunk the entry loads before it runs is the SQL tab's.
    const [entry] = Object.entries(manifest).filter(([, m]) => m.isEntry);
    expect(entry[0]).toBe("index.html");
    const loaded = staticClosure(manifest, entry[0]);
    expect([...loaded].map((k) => manifest[k].file)).not.toContain(sql.file);
    const dynamic = Object.values(manifest).filter((m) => m.dynamicImports?.includes(sqlKey));
    expect(dynamic.length).toBeGreaterThan(0);
  });
});
