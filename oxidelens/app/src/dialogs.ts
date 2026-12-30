// The native file and folder pickers (`@tauri-apps/plugin-dialog`: the `dialog:allow-open` and `dialog:allow-save`
// capabilities). Screens call these wrappers, never the plugin, so tests replace one module. Under `npm run dev:mock`
// there is no desktop window to ask, so each picker answers a fixed fake path.
import { open, save } from "@tauri-apps/plugin-dialog";

const CASE_FILTER = [{ name: "OxideLens case", extensions: ["duckdb"] }];
const CSV_FILTER = [{ name: "CSV", extensions: ["csv"] }, { name: "All files", extensions: ["*"] }];

const single = (r: string | string[] | null): string | null => (Array.isArray(r) ? (r[0] ?? null) : r);

/** Where a new case file goes (a save dialog filtered to `*.duckdb`); `null` when the analyst cancels. */
export async function pickNewCasePath(): Promise<string | null> {
  if (__OXL_MOCK__) return "/mock/new-case.duckdb";
  return save({ title: "New case", filters: CASE_FILTER, defaultPath: "case.duckdb" });
}

/** An existing case file to open. */
export async function pickCaseFile(): Promise<string | null> {
  if (__OXL_MOCK__) return "/mock/case.duckdb";
  return single(await open({ title: "Open case", multiple: false, directory: false, filters: CASE_FILTER }));
}

/** A processed run folder to load. */
export async function pickRunFolder(): Promise<string | null> {
  if (__OXL_MOCK__) return "/mock/Processed-run";
  return single(await open({ title: "Load run", multiple: false, directory: true }));
}

/** A trace folder to load, or a folder that holds traces. */
export async function pickTraceFolder(): Promise<string | null> {
  if (__OXL_MOCK__) return "/mock/trace";
  return single(await open({ title: "Load trace", multiple: false, directory: true }));
}

const VIEW_FILTER = [{ name: "OxideLens view", extensions: ["json"] }];
const NOTEBOOK_FILTER = [{ name: "OxideLens notebook", extensions: ["json"] }, { name: "All files", extensions: ["*"] }];

/** Where the case's notebook file goes (a save dialog); `null` when the analyst cancels. */
export async function pickNotebookSavePath(): Promise<string | null> {
  if (__OXL_MOCK__) return "/mock/notebook-export.json";
  return save({ title: "Export notebook", filters: NOTEBOOK_FILTER, defaultPath: "notebook.json" });
}

/** A notebook file to import. Under `dev:mock`, the name of the file whose recorded import the mock replays. */
export async function pickNotebookFile(): Promise<string | null> {
  if (__OXL_MOCK__) return "/mock/notebook.json";
  return single(await open({ title: "Import notebook", multiple: false, directory: false, filters: NOTEBOOK_FILTER }));
}

/** Where a grid's CSV export goes (a save dialog); `null` when the analyst cancels. */
export async function pickCsvSavePath(): Promise<string | null> {
  if (__OXL_MOCK__) return "/mock/export.csv";
  return save({ title: "Export CSV", filters: [{ name: "CSV", extensions: ["csv"] }], defaultPath: "export.csv" });
}

/** Where a saved view's JSON file goes (a save dialog); `null` when the analyst cancels. */
export async function pickViewSavePath(): Promise<string | null> {
  if (__OXL_MOCK__) return "/mock/view.json";
  return save({ title: "Export view", filters: VIEW_FILTER, defaultPath: "view.json" });
}

/** A view file to import. */
export async function pickViewFile(): Promise<string | null> {
  if (__OXL_MOCK__) return "/mock/view.json";
  return single(await open({ title: "Import view", multiple: false, directory: false, filters: VIEW_FILTER }));
}

/** A CSV file to open as a loose file. */
export async function pickCsvFile(): Promise<string | null> {
  if (__OXL_MOCK__) return "/mock/loose.csv";
  return single(await open({ title: "Open CSV", multiple: false, directory: false, filters: CSV_FILTER }));
}

export type RecordExport = "timeline" | "workbook" | "report";

const RECORD_FILES: Record<RecordExport, { title: string; suffix: string; filter: { name: string; extensions: string[] } }> = {
  timeline: { title: "Export timeline CSV", suffix: "timeline.csv", filter: { name: "CSV", extensions: ["csv"] } },
  workbook: { title: "Export XLSX workbook", suffix: "case.xlsx", filter: { name: "XLSX workbook", extensions: ["xlsx"] } },
  report: { title: "Export report", suffix: "report.md", filter: { name: "Markdown", extensions: ["md"] } },
};

/** Where a case-record export goes (a save dialog, named `<case name>-<kind>`); `null` when the analyst cancels. */
export async function pickRecordExportPath(kind: RecordExport, caseName: string): Promise<string | null> {
  const f = RECORD_FILES[kind];
  // control characters and path separators have no place in a suggested file name
  const base = [...caseName].map((c) => (c.charCodeAt(0) < 32 || "\\/:*?\"<>|".includes(c) ? "_" : c)).join("").trim() || "case";
  const name = `${base}-${f.suffix}`;
  if (__OXL_MOCK__) return `/mock/${name}`;
  return save({ title: f.title, filters: [f.filter, { name: "All files", extensions: ["*"] }], defaultPath: name });
}

const TOML_FILTER = [{ name: "TOML", extensions: ["toml"] }, { name: "All files", extensions: ["*"] }];

/** The TriageSuite binary to process captures with. */
export async function pickSuiteBinary(): Promise<string | null> {
  if (__OXL_MOCK__) return "/mock/TriageSuite";
  return single(await open({ title: "TriageSuite binary", multiple: false, directory: false }));
}

/** An existing TriageSuite config (TOML). */
export async function pickConfigFile(): Promise<string | null> {
  if (__OXL_MOCK__) return "/mock/triage.toml";
  return single(await open({ title: "TriageSuite config", multiple: false, directory: false, filters: TOML_FILTER }));
}

/** Where *Create from example* writes a new TOML (a save dialog); `null` when the analyst cancels. */
export async function pickConfigSavePath(): Promise<string | null> {
  if (__OXL_MOCK__) return "/mock/new-triage.toml";
  return save({ title: "Create config from example", filters: TOML_FILTER, defaultPath: "triage.toml" });
}

const many = (r: string | string[] | null): string[] => (r === null ? [] : Array.isArray(r) ? r : [r]);

/** Capture folders to process (one or more); empty when the analyst cancels. */
export async function pickCaptureFolders(): Promise<string[]> {
  if (__OXL_MOCK__) return ["/mock/captures/WS02"];
  return many(await open({ title: "Add capture folders", multiple: true, directory: true }));
}

/** Capture archives (`.zip`) to process; empty when the analyst cancels. */
export async function pickCaptureZips(): Promise<string[]> {
  if (__OXL_MOCK__) return ["/mock/captures/WS01.zip"];
  return many(
    await open({ title: "Add capture archives", multiple: true, directory: false, filters: [{ name: "Capture archive", extensions: ["zip"] }] }),
  );
}

/** Release zips of Hayabusa and Takajo, or of Hayabusa's rules, to install from; empty when the analyst cancels. */
export async function pickToolZips(): Promise<string[]> {
  if (__OXL_MOCK__) return ["/mock/hayabusa-3.4.0.zip", "/mock/takajo-2.9.0.zip"];
  return many(
    await open({ title: "Import release zips", multiple: true, directory: false, filters: [{ name: "Release zip", extensions: ["zip"] }] }),
  );
}

/** The folder the open case's processed runs go under. */
export async function pickOutputFolder(): Promise<string | null> {
  if (__OXL_MOCK__) return "/mock/out";
  return single(await open({ title: "Output folder for processed runs", multiple: false, directory: true }));
}
