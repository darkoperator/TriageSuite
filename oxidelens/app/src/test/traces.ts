// A relation of traces for the mock (`setMockRecorded`): the backend's recorder loads no trace, so this one is written
// by hand, with the columns the engine puts first and rows as a trace has them.
import type { ColumnMeta } from "../contract/generated/ColumnMeta";
import type { RecordedRelation } from "./fixtures";

const column = (name: string, over: Partial<ColumnMeta> = {}): ColumnMeta => ({
  name, role: "data", sql_type: null, time_semantics: null, origin: null, ...over,
});

const TRACE = "WS01-2026-03-14T101500Z";

/** `trace_sessions` (or `name`) with an `exact` row, a `time_only` one, and one that is routine. */
export function traceRelation(name = "trace_sessions"): RecordedRelation {
  return {
    info: {
      name, kind: "dataset", tool: "Trace", rows: 3, hosts: ["WS01"], primary_time: "time_utc", evidence_path_column: null, host_column: "_triage_host",
    },
    columns: [
      column("_triage_run_id", { role: "run_id" }), column("_triage_host", { role: "host" }), column("_triage_identity", { role: "identity" }),
      column("_triage_output_file", { role: "output_file" }),
      column("time_utc", { sql_type: "TIMESTAMP", time_semantics: "utc" }),
      column("summary"), column("link"), column("basis"), column("routine"),
    ],
    rows: [
      [TRACE, "WS01", null, "sessions.csv", "2026-01-05T02:40:00.0000000Z", "jdoe logged on", "exact", "Security 4624", null],
      [TRACE, "WS01", null, "sessions.csv", "2026-01-05T02:41:00.0000000Z", "time_only", "time_only", "the time", null],
      [TRACE, "WS01", null, "sessions.csv", "2026-01-05T02:42:00.0000000Z", "WS01$ logged on", "exact", "Security 4624", "machine account"],
    ],
    failed: [],
    summary: ["jdoe logged on · exact", "time_only · time_only", "WS01$ logged on · exact"],
    time_us: [1767580800000000, 1767580860000000, 1767580920000000],
  };
}
