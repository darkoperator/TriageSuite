// The Overview (screen 03), the tab a case opens on: what the case holds and whether the evidence is intact. From top
// to bottom: the title, its tagline and the display-zone picker; the host cards; Needs attention; dataset coverage; the
// loaded sources, each with *Remove* (`Sources`).
//
// Three reads, each by the late-answer rules (`useCaseRead`): keyed by the case and the display zone, so an answer for
// another case or zone is never drawn, and re-read on `case-changed` while the last answer stays up. The host cards
// follow every change (a mark moves their counts); coverage and the checks follow only a change that can move the data
// they read. A hidden Overview reads nothing; shown again, it reads what changed meanwhile.
import { useCallback, useRef, useState, type ReactNode } from "react";
import { attention, coverage as readCoverage, hostCards } from "../api";
import type { CheckRun } from "../contract/generated/CheckRun";
import type { Coverage as CoverageData } from "../contract/generated/Coverage";
import type { FindingOpen } from "../contract/generated/FindingOpen";
import type { HostCards as Cards } from "../contract/generated/HostCards";
import ZonePicker from "../grid/ZonePicker";
import { messageOf } from "../records/outcomes";
import { useCaseRead, type ReadState } from "../records/useCaseRead";
import { useShell } from "../shell/context";
import { OVERVIEW_ID } from "../shell/tabs";
import { displaySafe } from "../text";
import Attention from "./Attention";
import { PrimaryTimeDialog } from "./CatalogDialogs";
import Coverage from "./Coverage";
import HostCards from "./HostCards";
import Sources from "./Sources";
import { conversionTab, findingTab, hostTab, looseTab } from "./open";
import "./overview.css";

/** The `case-changed` kinds that move nothing coverage or a check reads: the analyst's own notes on the data. */
const KEEPS_DATA: ReadonlySet<string> = new Set(["marks", "tags", "notes", "entries", "records", "views", "notebook"]);

/**
 * A counter that rises with each change that can move the data (`change.kinds` holds every kind since the last render,
 * so a load followed by a mark before React draws still counts as a load).
 */
function useDataEpoch(change: { generation: number; kinds: string[] }): number {
  const [seen, setSeen] = useState({ generation: change.generation, epoch: 0 });
  if (seen.generation === change.generation) return seen.epoch;
  const epoch = change.kinds.every((k) => KEEPS_DATA.has(k)) ? seen.epoch : seen.epoch + 1;
  setSeen({ generation: change.generation, epoch });
  return epoch;
}

/** `value` as it was when the tab was last shown: a hidden Overview asks for nothing new. */
function useWhileShown<T extends string | number>(value: T, active: boolean): T {
  const [shown, setShown] = useState(value);
  if (active && shown !== value) {
    setShown(value);
    return value;
  }
  return active ? value : shown;
}

/** The answer, the read's failure in words, or neither while the first read runs. */
function parts<T>(r: ReadState<T> | null): { value: T | null; error: string | null } {
  if (r === null) return { value: null, error: null };
  return r.error !== undefined ? { value: null, error: messageOf(r.error) } : { value: r.value as T, error: null };
}

export default function Overview({ active }: { active: boolean }): ReactNode {
  const { summary, change, reportError, reportNote, openScoped, openDataset, showHostDatasets, writerBusy = false } = useShell();
  const zone = summary.display_zone;
  const dataEpoch = useDataEpoch(change);
  // Nothing is read until the tab is first shown (a case can reopen on a dataset tab).
  const [everShown, setEverShown] = useState(active);
  if (active && !everShown) setEverShown(true);
  const key = useWhileShown(JSON.stringify([summary.case_id, zone]), active);
  const base = everShown ? key : null;
  const cardsGen = useWhileShown(change.generation, active);
  const dataGen = useWhileShown(dataEpoch, active);

  const cards = parts(useCaseRead<Cards>(base && `cards:${base}`, cardsGen, (next) => hostCards(zone, "overview:cards", next()), reportError));
  const cov = parts(useCaseRead<CoverageData>(base && `coverage:${base}`, dataGen, (next) => readCoverage(zone, "overview:coverage", next()), reportError));
  const checks = parts(useCaseRead<CheckRun[]>(base && `attention:${base}`, dataGen, (next) => attention(zone, "overview:attention", next()), reportError));

  const openFinding = useCallback(
    (open: Extract<FindingOpen, { kind: "dataset" | "conversion_failures" }>) =>
      openScoped(open.kind === "dataset" ? findingTab(open) : conversionTab(open.relation, open.column)),
    [openScoped],
  );
  const openHost = useCallback((relation: string, host: string) => openScoped(hostTab(relation, host)), [openScoped]);
  const openLoose = useCallback(
    (relation: string) => {
      const tab = looseTab(relation, summary.relations.find((r) => r.name === relation)?.host_column ?? null);
      if (tab === null) openDataset(relation);
      else openScoped(tab);
    },
    [summary.relations, openScoped, openDataset],
  );
  const onOpenDatasets = useCallback((host: string) => showHostDatasets?.(host), [showHostDatasets]);
  // The relation whose primary time is being picked ("pick one to type it").
  const [picking, setPicking] = useState<string | null>(null);
  // After a pick the row's "pick one to type it" goes: focus lands on the row's own header, which stays, or else on
  // the coverage heading.
  const coverageBox = useRef<HTMLElement>(null);
  const afterPick = useCallback((relation: string) => {
    const box = coverageBox.current;
    const name = displaySafe(relation);
    const row = [...(box?.querySelectorAll<HTMLElement>("tbody th[scope=row]") ?? [])].find((th) => th.textContent === name);
    return row ?? box?.querySelector<HTMLElement>("#overview-coverage-head") ?? null;
  }, []);

  const covData = cov.value;
  return (
    <div className="overview">
      <header className="overview-head">
        <h2>Overview</h2>
        <span className="overview-tagline">
          what this case holds, and whether the evidence is intact — read this before concluding anything from an absence
        </span>
        <span className="overview-head-tools">
          <ZonePicker zone={zone} tabId={OVERVIEW_ID} onError={reportError} />
        </span>
      </header>
      <HostCards cards={cards.value} error={cards.error} zone={displaySafe(zone)} onOpenDatasets={onOpenDatasets} />
      <Attention checks={checks.value} error={checks.error} actions={{ openFinding }} />
      <section className="overview-panel coverage" aria-labelledby="overview-coverage-head" ref={coverageBox}>
        <h3 className="overview-panel-head" id="overview-coverage-head" tabIndex={-1}>
          <span>Dataset coverage</span>
          <span className="overview-panel-sub">
            {covData === null ? "" : ` · ${covData.relations_total.toLocaleString("en-US")} datasets`}
            {" · rows per host and the time each one covers"}
          </span>
        </h3>
        <Coverage coverage={covData} error={cov.error} onPickPrimaryTime={setPicking} actions={{ openHost, openLoose }} />
      </section>
      <section className="overview-panel sources" aria-labelledby="overview-sources-head">
        <h3 className="overview-panel-head" id="overview-sources-head">
          <span>Loaded sources</span>
          <span className="overview-panel-sub">{" · each run and file loaded into the case"}</span>
        </h3>
        <Sources
          sources={summary.sources} busy={writerBusy} onError={reportError}
          onNote={(text) => (reportNote ? reportNote(text) : undefined)}
        />
      </section>
      {picking !== null && <PrimaryTimeDialog relation={picking} onClose={() => setPicking(null)} afterSave={() => afterPick(picking)} />}
    </div>
  );
}
