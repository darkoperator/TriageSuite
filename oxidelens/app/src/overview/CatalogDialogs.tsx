// The two catalog dialogs the Overview opens: *Declare type and zone* for one column (`undeclared_zone`'s finding) and
// *Primary time* for one relation (coverage's "pick one to type it"). Each offers every value the contract types
// allow and sends the analyst's choice; the engine decides what it accepts, and its refusal is shown in the dialog,
// which stays open. Nothing here checks a combination: a timestamp with no zone, or `local`, is the engine's to refuse.
import { useRef, useState, type FormEvent, type ReactNode } from "react";
import { columnDeclare, columns as readColumns, primaryTimeSet } from "../api";
import type { ColumnMeta } from "../contract/generated/ColumnMeta";
import type { SqlType } from "../contract/generated/SqlType";
import type { TimeSemantics } from "../contract/generated/TimeSemantics";
import { messageOf } from "../records/outcomes";
import RecordDialog from "../records/RecordDialog";
import { useCaseRead } from "../records/useCaseRead";
import { useShell } from "../shell/context";
import { displaySafe } from "../text";

// Every value of the generated unions: a `Record` over the union must name each, so a variant added in Rust breaks
// the build here until it is listed.
const SQL_TYPES: Record<SqlType, string> = { TIMESTAMP: "TIMESTAMP (a time)", BIGINT: "BIGINT", UBIGINT: "UBIGINT", BOOLEAN: "BOOLEAN" };
const ZONES: Record<TimeSemantics, string> = {
  utc: "UTC: the text is UTC, shown in the display zone",
  unknown: "unknown: shown as written, marked ?tz",
  local: "local: the host's own clock",
};
/** The zone select's "no zone" choice, for a type that is not a time. */
const NO_ZONE = "";

const typeText = (c: ColumnMeta) =>
  c.sql_type === null ? "text" : c.sql_type === "TIMESTAMP" ? `TIMESTAMP · ${c.time_semantics ?? "no zone"}` : c.sql_type;

/** A write in flight and the engine's refusal of the last one; `run` closes the dialog when the write is done. */
function useSave(onClose: () => void) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const live = useRef(true);
  const run = async (work: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await work();
      if (live.current) onClose();
    } catch (e) {
      if (live.current) setError(messageOf(e));
    } finally {
      if (live.current) setBusy(false);
    }
  };
  const close = () => {
    live.current = false;
    onClose();
  };
  return { busy, error, run, close };
}

/** The relation's columns as the catalog describes them, read once for the dialog. */
function useColumns(relation: string) {
  const { change, reportError } = useShell();
  const read = useCaseRead<ColumnMeta[]>(`dialog-columns:${relation}`, change.generation, (next) => readColumns(relation, "overview:dialog-columns", next()), reportError);
  return { columns: read?.value ?? null, error: read?.error === undefined ? null : messageOf(read.error) };
}

export function DeclareZoneDialog({ relation, column, onClose }: { relation: string; column: string; onClose(): void }): ReactNode {
  const { columns, error: readError } = useColumns(relation);
  const [sqlType, setSqlType] = useState<SqlType>("TIMESTAMP");
  const [zone, setZone] = useState<TimeSemantics | typeof NO_ZONE>("utc");
  const save = useSave(onClose);
  const now = columns?.find((c) => c.name === column);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void save.run(() => columnDeclare(relation, column, sqlType, zone === NO_ZONE ? null : zone));
  };
  return (
    <RecordDialog label={displaySafe(`Declare type and zone: ${relation}.${column}`)} onClose={save.close} error={save.error ?? readError}>
      <form className="catalog-form" onSubmit={submit}>
        <p className="form-hint">
          {now !== undefined ? displaySafe(`Now: ${typeText(now)}.`) : readError !== null ? "The column could not be read." : "Reading the column…"}
        </p>
        <label className="form-field">
          <span>Type</span>
          <select value={sqlType} onChange={(e) => setSqlType(e.target.value as SqlType)}>
            {(Object.keys(SQL_TYPES) as SqlType[]).map((t) => (
              <option key={t} value={t}>{SQL_TYPES[t]}</option>
            ))}
          </select>
        </label>
        <label className="form-field">
          <span>Zone</span>
          <select value={zone} onChange={(e) => setZone(e.target.value as TimeSemantics | typeof NO_ZONE)}>
            {(Object.keys(ZONES) as TimeSemantics[]).map((z) => (
              <option key={z} value={z}>{ZONES[z]}</option>
            ))}
            <option value={NO_ZONE}>none: not a time</option>
          </select>
        </label>
        <div className="form-buttons">
          <button type="submit" disabled={save.busy}>Declare</button>
          <button type="button" onClick={save.close}>Cancel</button>
        </div>
      </form>
    </RecordDialog>
  );
}

/**
 * The relation's primary time: one of its typed time columns, or another of its data columns typed as a time on the
 * way (declared `TIMESTAMP` in the zone chosen, then made the primary time). Either write's refusal is shown.
 */
export function PrimaryTimeDialog({ relation, onClose }: { relation: string; onClose(): void }): ReactNode {
  const { columns, error: readError } = useColumns(relation);
  const [picked, setPicked] = useState<string | null>(null);
  const [zone, setZone] = useState<TimeSemantics>("utc");
  const save = useSave(onClose);
  const data = (columns ?? []).filter((c) => c.role === "data");
  const times = data.filter((c) => c.sql_type === "TIMESTAMP");
  const others = data.filter((c) => c.sql_type !== "TIMESTAMP");
  const choice = picked ?? times[0]?.name ?? others[0]?.name ?? null;
  const typed = times.some((c) => c.name === choice);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (choice === null) return;
    void save.run(async () => {
      if (!typed) await columnDeclare(relation, choice, "TIMESTAMP", zone);
      await primaryTimeSet(relation, choice);
    });
  };
  return (
    <RecordDialog label={displaySafe(`Primary time: ${relation}`)} onClose={save.close} error={save.error ?? readError}>
      <form className="catalog-form" onSubmit={submit}>
        {columns === null ? (
          <p className="form-hint">{readError !== null ? "The columns could not be read." : "Reading the columns…"}</p>
        ) : data.length === 0 ? (
          <p className="form-hint">This relation has no data column to type.</p>
        ) : (
          <>
            <p className="form-hint">
              {times.length === 0 ? "No column is typed as a time yet: pick one to type it." : "The timeline, the histogram and the default order follow it."}
            </p>
            <label className="form-field">
              <span>Column</span>
              <select value={choice ?? ""} onChange={(e) => setPicked(e.target.value)}>
                {times.length > 0 && (
                  <optgroup label="Typed times">
                    {times.map((c) => (
                      <option key={c.name} value={c.name}>{displaySafe(`${c.name} · ${c.time_semantics ?? "no zone"}`)}</option>
                    ))}
                  </optgroup>
                )}
                {others.length > 0 && (
                  <optgroup label="Type as a time">
                    {others.map((c) => (
                      <option key={c.name} value={c.name}>{displaySafe(`${c.name} · ${typeText(c)}`)}</option>
                    ))}
                  </optgroup>
                )}
              </select>
            </label>
            {!typed && (
              <label className="form-field">
                <span>Its zone</span>
                <select value={zone} onChange={(e) => setZone(e.target.value as TimeSemantics)}>
                  {(Object.keys(ZONES) as TimeSemantics[]).map((z) => (
                    <option key={z} value={z}>{ZONES[z]}</option>
                  ))}
                </select>
              </label>
            )}
          </>
        )}
        <div className="form-buttons">
          <button type="submit" disabled={save.busy || choice === null}>{typed ? "Use it" : "Type it and use it"}</button>
          <button type="button" onClick={save.close}>Cancel</button>
        </div>
      </form>
    </RecordDialog>
  );
}
