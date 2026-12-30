// DEV AND TEST ONLY: the mock backend's case record (timeline entries, their evidence, the host, account and IOC
// records, links, tags, notes and the history), for `backend.ts` to answer the record commands from. Seeded with an
// analyst's reviewed entry, an agent's unreviewed one, an analyst's undated draft and an agent's undated entry, records
// of every kind, and the engine fixtures' hostile record values (`HOSTILE_RECORD`) in titles, descriptions, notes and
// IOC values. All names are synthetic.
//
// Like the rest of the mock it holds no rules beyond what a screen needs to see answers of the right shape: a missing
// entry or record is `not_found`, an undated entry is not reviewed, an entry needs a title. Validation, ownership (S3)
// and canonical forms are the engine's; do not test them here. An entry's candidates are not read from its rows at all:
// they are the engine's recorded pages, replayed (`entryCandidates`).
import type { AccountRecord } from "../contract/generated/AccountRecord";
import type { CaseRecord } from "../contract/generated/CaseRecord";
import type { Candidate } from "../contract/generated/Candidate";
import type { CandidateKey } from "../contract/generated/CandidateKey";
import type { Entry } from "../contract/generated/Entry";
import type { EntryChanges } from "../contract/generated/EntryChanges";
import type { EntryLink } from "../contract/generated/EntryLink";
import type { EntryQuery } from "../contract/generated/EntryQuery";
import type { EntryStatus } from "../contract/generated/EntryStatus";
import type { Evidence } from "../contract/generated/Evidence";
import type { HistoryRow } from "../contract/generated/HistoryRow";
import type { HostRecord } from "../contract/generated/HostRecord";
import type { IocRecord } from "../contract/generated/IocRecord";
import type { IocType } from "../contract/generated/IocType";
import type { IocTypeCount } from "../contract/generated/IocTypeCount";
import type { Listing } from "../contract/generated/Listing";
import type { LogonCount } from "../contract/generated/LogonCount";
import type { LogonSummary } from "../contract/generated/LogonSummary";
import type { MarkKind } from "../contract/generated/MarkKind";
import type { MarkState } from "../contract/generated/MarkState";
import type { Note } from "../contract/generated/Note";
import type { PromoteOutcome } from "../contract/generated/PromoteOutcome";
import type { RecordKind } from "../contract/generated/RecordKind";
import type { RecordOrderBy } from "../contract/generated/RecordOrderBy";
import type { RecordQuery } from "../contract/generated/RecordQuery";
import type { RecordSpec } from "../contract/generated/RecordSpec";
import type { RecordStatus } from "../contract/generated/RecordStatus";
import type { RowOutcome } from "../contract/generated/RowOutcome";
import type { Sightings } from "../contract/generated/Sightings";
import type { TagInfo } from "../contract/generated/TagInfo";
import type { TextChange } from "../contract/generated/TextChange";
import type { RecordedCandidates } from "../test/fixtures";
import { HOSTILE, HOSTILE_RECORD } from "./generated";

const fail = (code: "not_found" | "invalid" | "refused", message: string): never => {
  throw { code, message };
};

const NOW = "2026-01-10T12:00:00.000000Z";
/** The agent the mock's agent items are recorded under. */
export const MOCK_AGENT = "agent:triage-bot";

/** The engine's `TACTICS` (`oxl-engine/src/record/mod.rs`), in its order, which the `tactics` command answers. */
export const TACTICS = [
  "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation",
  "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control",
  "Exfiltration", "Impact",
] as const;

/** What the record reads about one row of the mock's data. */
export interface RowFacts {
  relation: string;
  /** The row is from a trace. */
  derived: boolean;
  host: string | null;
  /** The primary time as the engine writes an entry's time (six fractional digits), or null. */
  time: string | null;
  summary: string;
  /** The cells by column name, for candidates, sightings and logons. */
  cells: ReadonlyArray<readonly [string, string | null]>;
}

/** Every row of the mock's data, as `RowFacts`, by id; null for a row the mock does not have. */
export interface Rows {
  facts(rowId: number): RowFacts | null;
  all(): Iterable<[number, RowFacts]>;
}

interface Link {
  entry: number;
  kind: RecordKind;
  id: number;
}

/** Entries are kept without their derived `hosts`, `evidence_rows`, `time_shown`, `links` and `mark`, which `shown` fills in. */
type StoredEntry = Omit<Entry, "hosts" | "evidence_rows" | "time_shown" | "time_us" | "links" | "mark">;
type Computed = "entries" | "first_seen" | "last_seen" | "first_seen_shown" | "last_seen_shown";
type StoredRecord = Omit<HostRecord, Computed> &
  Partial<Omit<AccountRecord, keyof HostRecord>> &
  Partial<Omit<IocRecord, keyof HostRecord>>;

export interface MockRecords {
  entries: Map<number, StoredEntry>;
  evidence: Map<number, Evidence[]>;
  hosts: HostRecord[];
  accounts: AccountRecord[];
  iocs: IocRecord[];
  links: Link[];
  tags: Map<number, Map<string, string>>;
  notes: Note[];
  history: HistoryRow[];
  /** The mark each row stores (S, X), with who set it, under whatever its evidence derives over it (S2). */
  stored: Map<number, StoredMark>;
  next: { entry: number; host: number; account: number; ioc: number; note: number; history: number };
}

const page = <T>(all: T[], limit: number, offset: number): Listing<T> => ({
  items: all.slice(offset, offset + limit),
  truncated: offset + limit < all.length,
});

const recordBase = (id: number, by: string, status: RecordStatus) => ({
  id, status, created_by: by, created_at: NOW, modified_by: by, modified_at: NOW,
  agent_added: by.startsWith("agent:"), agent_reason: null, deleted: false, entries: 0, first_seen: null, last_seen: null, first_seen_shown: null,
  last_seen_shown: null,
});

function entryBase(id: number, title: string, by: string, time: string | null, source: string | null): StoredEntry {
  return {
    id, time, time_source: time === null ? null : source, needs_time: time === null, title, description: "",
    tactic: null, technique_ids: [], status: by.startsWith("agent:") ? "unreviewed" : "draft", created_by: by,
    created_at: NOW, modified_by: by, modified_at: NOW, reviewed_by: null, agent_added: by.startsWith("agent:"),
    agent_reason: null,
  };
}

/** The seeded record. `analyst` is who the analyst's items are by. */
export interface StoredMark {
  kind: MarkKind;
  by: string;
}

export function seedRecords(rows: Rows, analyst: string, suspicious: Iterable<number>): MockRecords {
  const r: MockRecords = {
    entries: new Map(), evidence: new Map(), hosts: [], accounts: [], iocs: [], links: [], tags: new Map(),
    notes: [], history: [], stored: new Map([...suspicious].map((id): [number, StoredMark] => [id, { kind: "suspicious", by: analyst }])),
    next: { entry: 1, host: 1, account: 1, ioc: 1, note: 1, history: 1 },
  };
  const host = (name: string, by: string, status: RecordStatus, note = "") => {
    r.hosts.push({ ...recordBase(r.next.host++, by, status), name, role: "", note });
  };
  host("WS01", analyst, "reviewed");
  host("SRV01", MOCK_AGENT, "unreviewed", HOSTILE_RECORD[2]);
  r.accounts.push(
    {
      ...recordBase(r.next.account++, analyst, "reviewed"), name: "jdoe", domain: "ACME", sid: null,
      description: HOSTILE_RECORD[0], privilege: "standard", note: "", hosts_seen: [],
    },
    {
      ...recordBase(r.next.account++, MOCK_AGENT, "unreviewed"), name: "svc_backup", domain: null, sid: null,
      description: "", privilege: "service", note: HOSTILE_RECORD[4], hosts_seen: [],
    },
  );
  const ioc = (ioc_type: IocRecord["ioc_type"], value: string, by: string, status: RecordStatus, note = "") => {
    r.iocs.push({
      ...recordBase(r.next.ioc++, by, status), ioc_type, value, tool: null, attack_ids: [], note, hosts_seen: [],
    });
  };
  ioc("ip", "203.0.113.7", analyst, "reviewed");
  ioc("other", HOSTILE_RECORD[1], MOCK_AGENT, "unreviewed");
  ioc("file_name", HOSTILE_RECORD[2], analyst, "reviewed", HOSTILE_RECORD[4]);

  // E-1: an analyst's, reviewed, from row 7; E-2: an agent's, from row 12; E-3 and E-4: undated.
  const reviewed = attachNew(r, rows, analyst, 7, "Failed logon burst from 203.0.113.7");
  const e1 = r.entries.get(reviewed)!;
  Object.assign(e1, { status: "reviewed", reviewed_by: analyst, tactic: "Credential Access", technique_ids: ["T1110"] });
  link(r, reviewed, "account", 1, analyst);
  link(r, reviewed, "ioc", 1, analyst);
  const agent = attachNew(r, rows, MOCK_AGENT, 12, HOSTILE_RECORD[0]);
  r.entries.get(agent)!.description = HOSTILE_RECORD[4];
  link(r, agent, "ioc", 2, MOCK_AGENT);
  const draft = entryBase(r.next.entry++, HOSTILE_RECORD[1], analyst, null, null);
  draft.description = HOSTILE_RECORD[3];
  r.entries.set(draft.id, draft);
  const wiped = entryBase(r.next.entry++, "Possible log wipe", MOCK_AGENT, null, null);
  wiped.description = HOSTILE.bidi;
  r.entries.set(wiped.id, wiped);
  for (const id of [reviewed, agent, draft.id, wiped.id]) addHistory(r, analyst, "entry", String(id), "entry_create");

  r.tags.set(5, new Map([["seen", analyst]]));
  r.notes.push({ id: r.next.note++, row_id: 5, text: HOSTILE.html, written_by: analyst, written_at: NOW });
  return r;
}

function addHistory(r: MockRecords, by: string, target_kind: string, target_id: string, action: string): void {
  r.history.push({ id: r.next.history++, at: NOW, by, target_kind, target_id, action, before: null, after: null });
}

/** The host record named `name` (ASCII case ignored), made when the case has none (S7). */
function ensureHost(r: MockRecords, name: string, by: string): number {
  const found = r.hosts.find((h) => !h.deleted && h.name.toLowerCase() === name.toLowerCase());
  if (found) return found.id;
  const id = r.next.host++;
  r.hosts.push({ ...recordBase(id, by, by.startsWith("agent:") ? "unreviewed" : "reviewed"), name, role: "", note: "" });
  return id;
}

function link(r: MockRecords, entry: number, kind: RecordKind, id: number, by: string): void {
  if (!r.links.some((l) => l.entry === entry && l.kind === kind && l.id === id)) {
    r.links.push({ entry, kind, id });
    addHistory(r, by, "link", `entry_${kind}:${entry}:${id}`, "link_add");
  }
}

/** Attach row `rowId` to `entry`, linking its host; false for a row the mock does not have. */
function attach(r: MockRecords, rows: Rows, by: string, entry: number, rowId: number): boolean {
  const facts = rows.facts(rowId);
  if (!facts) return false;
  const held = r.evidence.get(entry) ?? [];
  if (!held.some((e) => e.row_id === rowId)) {
    held.push({
      row_id: rowId, relation: facts.relation, host: facts.host, standing: "unchanged", summary: facts.summary,
      derived: facts.derived, attached_by: by, attached_at: NOW,
    });
    r.evidence.set(entry, held);
    if (facts.host) link(r, entry, "host", ensureHost(r, facts.host, by), by);
  }
  return true;
}

/** A new entry with row `rowId` as its evidence, timed by the row; its id. */
function attachNew(r: MockRecords, rows: Rows, by: string, rowId: number, title?: string): number {
  const facts = rows.facts(rowId)!;
  const entry = entryBase(r.next.entry++, title ?? (facts.summary.slice(0, 120) || `Row ${rowId}`), by, facts.time, "row");
  r.entries.set(entry.id, entry);
  attach(r, rows, by, entry.id, rowId);
  return entry.id;
}

// --------------------------------------------------------------------------------------------------------- reads

const liveRecords = (r: MockRecords, kind: RecordKind): StoredRecord[] =>
  (kind === "host" ? r.hosts : kind === "account" ? r.accounts : r.iocs).filter((x) => !x.deleted) as StoredRecord[];

function stored(r: MockRecords, kind: RecordKind, id: number): StoredRecord {
  const all = (kind === "host" ? r.hosts : kind === "account" ? r.accounts : r.iocs) as StoredRecord[];
  return all.find((x) => x.id === id) ?? fail("not_found", `no ${kind} ${id}`);
}

export function shownEntry(r: MockRecords, e: StoredEntry): Entry {
  const hosts = r.links
    .filter((l) => l.entry === e.id && l.kind === "host")
    .map((l) => r.hosts.find((h) => h.id === l.id && !h.deleted)?.name)
    .filter((n): n is string => n !== undefined)
    .sort();
  // Hosts, then accounts, then IOCs, each in link order, as the engine lists them.
  const links: EntryLink[] = (["host", "account", "ioc"] as const).flatMap((kind) =>
    r.links
      .filter((l) => l.entry === e.id && l.kind === kind)
      .flatMap((l): EntryLink[] => {
        const x = liveRecords(r, kind).find((y) => y.id === l.id);
        if (!x) return [];
        const label = kind === "host" ? x.name : kind === "account" ? (x.domain ? `${x.domain}\\${x.name}` : x.name) : `${x.ioc_type} ${x.value}`;
        return [{ kind, id: x.id, label }];
      }),
  );
  // The mock shows every time in UTC (see backend.ts): the engine's display text of a UTC time, `T` and `Z` dropped.
  const time_shown = e.time === null ? null : e.time.replace("T", " ").replace(/Z$/, "");
  const evidence_rows = (r.evidence.get(e.id) ?? []).length;
  // The mark the entry gives its rows (S2): an agent's unreviewed entry Agent: malicious, any other Malicious.
  const mark: MarkState | null = evidence_rows === 0 ? null : e.agent_added && e.status !== "reviewed" ? "agent_malicious" : "malicious";
  return { ...e, hosts, evidence_rows, time_shown, time_us: e.time === null ? null : epochMicros(e.time), links, mark };
}

/** A UTC time as the mock's display zone (UTC) shows it. */
const inZone = (t: string | null) => (t === null ? null : t.replace("T", " ").replace(/Z$/, ""));

function shownRecord(r: MockRecords, kind: RecordKind, x: StoredRecord): CaseRecord {
  const linked = r.links.filter((l) => l.kind === kind && l.id === x.id).map((l) => r.entries.get(l.entry)).filter((e) => e !== undefined);
  const times = linked.map((e) => e.time).filter((t): t is string => t !== null).sort();
  const hostsSeen = [...new Set(linked.flatMap((e) => shownEntry(r, e).hosts))].sort();
  const first = times[0] ?? null;
  const last = times[times.length - 1] ?? null;
  // The mock's display zone is UTC (see `shownEntry`): the engine's text of a UTC time, `T` and `Z` dropped.
  const counted = { entries: linked.length, first_seen: first, last_seen: last, first_seen_shown: inZone(first), last_seen_shown: inZone(last) };
  if (kind === "host") return { kind, ...(x as HostRecord), ...counted };
  if (kind === "account") return { kind, ...(x as unknown as AccountRecord), ...counted, hosts_seen: hostsSeen };
  return { kind, ...(x as unknown as IocRecord), ...counted, hosts_seen: hostsSeen };
}

/**
 * The engine's `epoch_us` of UTC text `YYYY-MM-DDTHH:MM:SS[.f]Z`, for the mock's entries only (the app never reads a
 * date): days from the civil date (Howard Hinnant's algorithm), then the clock and the fraction.
 */
export function epochMicros(utc: string): number {
  const n = (from: number, to: number) => Number(utc.slice(from, to));
  const [y0, m, d] = [n(0, 4), n(5, 7), n(8, 10)];
  const y = m <= 2 ? y0 - 1 : y0;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  const days = era * 146097 + doe - 719468;
  const seconds = days * 86400 + n(11, 13) * 3600 + n(14, 16) * 60 + n(17, 19);
  const fraction = utc.slice(19, -1).replace(".", "");
  return seconds * 1_000_000 + (fraction === "" ? 0 : Number(fraction.padEnd(6, "0").slice(0, 6)));
}

/** The Timeline's order: by time, the undated last, then by id. */
function timelineOrder(x: StoredEntry, y: StoredEntry): number {
  if (x.time !== y.time) return x.time === null ? 1 : y.time === null ? -1 : x.time < y.time ? -1 : 1;
  return x.id - y.id;
}

/** The attach picker's order: the most recently changed first, then the newest id. */
function recentOrder(x: StoredEntry, y: StoredEntry): number {
  if (x.modified_at !== y.modified_at) return x.modified_at < y.modified_at ? 1 : -1;
  return y.id - x.id;
}

/**
 * The engine's order by hosts seen (`hosts_seen_order`), ascending, for two records' host names, each list sorted as a
 * record carries it: how many hosts, compared as numbers, then the names as the sheet shows them, joined with ", ".
 * Negative when `a` sorts first, positive when `b` does, 0 when neither does.
 */
export function hostsSeenOrder(a: readonly string[], b: readonly string[]): number {
  if (a.length !== b.length) return a.length - b.length;
  const [x, y] = [a.join(", "), b.join(", ")];
  return x < y ? -1 : x > y ? 1 : 0;
}

export function entriesList(r: MockRecords, q: EntryQuery, limit: number, offset: number): Listing<Entry> {
  const text = q.text?.toLowerCase();
  const all = [...r.entries.values()]
    .map((e) => shownEntry(r, e))
    .filter((e) => q.status.length === 0 || q.status.includes(e.status))
    .filter((e) => !q.host || e.hosts.some((h) => h.toLowerCase() === q.host!.toLowerCase()))
    .filter((e) => !q.tactic || e.tactic === q.tactic)
    .filter((e) => !text || e.title.toLowerCase().includes(text) || e.description.toLowerCase().includes(text))
    .filter((e) => q.row === null || q.row === undefined || (r.evidence.get(e.id) ?? []).some((ev) => ev.row_id === q.row))
    .sort(q.order === "recent" ? recentOrder : timelineOrder);
  return page(all, limit, offset);
}

export function entryGet(r: MockRecords, id: number): Entry {
  const e = r.entries.get(id) ?? fail("not_found", `no entry E-${id}`);
  return shownEntry(r, e);
}

export function evidenceList(r: MockRecords, entry: number, limit: number, offset: number): Listing<Evidence> {
  entryGet(r, entry);
  return page(r.evidence.get(entry) ?? [], limit, offset);
}

export function recordsList(r: MockRecords, q: RecordQuery, limit: number, offset: number): Listing<CaseRecord> {
  let all = liveRecords(r, q.kind);
  const key = (x: StoredRecord) => (x.name ?? x.value ?? "").toLowerCase();
  // An account as it is shown, `DOMAIN\name` (the name alone without a domain): the engine narrows and ranks by it.
  const shown = (x: StoredRecord) => (q.kind === "account" && x.domain ? `${x.domain}\\${x.name}`.toLowerCase() : key(x));
  if (q.kind !== "ioc" && q.text) {
    const text = q.text.toLowerCase();
    all = all.filter((x) => shown(x).includes(text));
  }
  if (q.kind === "ioc") {
    const text = q.text?.toLowerCase();
    all = all
      .filter((x) => !q.ioc_type || x.ioc_type === q.ioc_type)
      .filter((x) => !q.tool || x.tool?.toLowerCase() === q.tool.toLowerCase())
      .filter((x) => !text || [x.value, x.tool, x.note].some((v) => v?.toLowerCase().includes(text)));
  }
  // The engine's `match_rank`: the whole text first, then a value that starts with it, then one that holds it; an
  // account by its name or its `DOMAIN\name`, whichever is closer. Then the list's own order: by name, an account's
  // domain next (none first), then id.
  const typed = q.text?.toLowerCase();
  const rankOf = (v: string) => (!typed ? 0 : v === typed ? 0 : v.startsWith(typed) ? 1 : 2);
  const rank = (x: StoredRecord) => Math.min(rankOf(key(x)), rankOf(shown(x)));
  const domain = (x: StoredRecord) => (q.kind === "account" ? (x.domain ?? "").toLowerCase() : "");
  const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);
  all = [...all].sort((x, y) => rank(x) - rank(y) || byText(key(x), key(y)) || byText(domain(x), domain(y)) || x.id - y.id);
  const shownAll = all.map((x) => shownRecord(r, q.kind, x));
  // The sheet's order, as the engine's `order_by`: one column either way, no value last, then the id.
  const order = q.order ?? null;
  if (order !== null) {
    // One column's value. Hosts seen is two keys, not one value: `hostsSeenOrder` compares them.
    const value = (by: Exclude<RecordOrderBy, "hosts_seen">, x: CaseRecord): string | number | null => {
      switch (by) {
        case "name": return x.kind === "host" ? x.name.toLowerCase() : x.kind === "account" ? shown(x as unknown as StoredRecord) : fail("invalid", "IOCs do not order by name");
        case "role": return x.kind === "host" ? x.role.toLowerCase() : fail("invalid", `${x.kind} records do not order by role`);
        case "sid": return x.kind === "account" ? x.sid : fail("invalid", `${x.kind} records do not order by sid`);
        case "privilege": return x.kind === "account" ? x.privilege : fail("invalid", `${x.kind} records do not order by privilege`);
        case "tool": return x.kind === "ioc" ? (x.tool?.toLowerCase() ?? null) : fail("invalid", `${x.kind} records do not order by tool`);
        case "status": return x.status;
        case "entries": return x.entries;
        case "first_seen": return x.first_seen;
        case "last_seen": return x.last_seen;
        case "type": return x.kind === "ioc" ? x.ioc_type : fail("invalid", `${x.kind} records do not order by type`);
        case "value": return x.kind === "ioc" ? x.value.toLowerCase() : fail("invalid", `${x.kind} records do not order by value`);
      }
    };
    const hosts = (x: CaseRecord) => (x.kind === "host" ? fail("invalid", "host records do not order by hosts_seen") : x.hosts_seen);
    const dir = order.descending ? -1 : 1;
    shownAll.sort((x, y) => {
      if (order.by === "hosts_seen") return hostsSeenOrder(hosts(x), hosts(y)) * dir || x.id - y.id;
      const a = value(order.by, x);
      const b = value(order.by, y);
      if (a === b) return x.id - y.id;
      if (a === null) return 1;
      if (b === null) return -1;
      return (a < b ? -1 : 1) * dir;
    });
  }
  return page(shownAll, limit, offset);
}

export const recordGet = (r: MockRecords, kind: RecordKind, id: number): CaseRecord => shownRecord(r, kind, stored(r, kind, id));

export function recordEntries(r: MockRecords, kind: RecordKind, id: number, limit: number, offset: number): Listing<Entry> {
  stored(r, kind, id);
  const linked = r.links.filter((l) => l.kind === kind && l.id === id).map((l) => r.entries.get(l.entry)).filter((e) => e !== undefined);
  return page(linked.sort(timelineOrder).map((e) => shownEntry(r, e)), limit, offset);
}

export function tagsList(r: MockRecords, limit: number, offset: number): Listing<TagInfo> {
  const byName = new Map<string, TagInfo>();
  for (const tags of r.tags.values()) {
    for (const [name, by] of tags) {
      const t = byName.get(name) ?? { name, rows: 0, created_by: by };
      t.rows += 1;
      byName.set(name, t);
    }
  }
  return page([...byName.values()].sort((x, y) => (x.name < y.name ? -1 : 1)), limit, offset);
}

/** A row's tags, sorted, as the row detail lists them. */
export const rowTags = (r: MockRecords, rowId: number): string[] => [...(r.tags.get(rowId)?.keys() ?? [])].sort();

/** The I key's guess, roughly as the engine's `guess_ioc_type` makes it (hashes, an IPv4 address, a URL, an email, a
 *  domain); the engine's own rule is tested in Rust. */
export function guessIocType(value: string): IocRecord["ioc_type"] | null {
  if (/^[0-9a-f]{64}$/i.test(value)) return "sha256";
  if (/^[0-9a-f]{40}$/i.test(value)) return "sha1";
  if (/^[0-9a-f]{32}$/i.test(value)) return "md5";
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return "ip";
  if (/^(https?|ftp):\/\/[^/\s]+/i.test(value)) return "url";
  if (/^[^@\s]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(value)) return "email";
  if (/^[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})+$/.test(value)) return "domain";
  return null;
}

export const notesList = (r: MockRecords, rowId: number, limit: number, offset: number): Listing<Note> =>
  page(r.notes.filter((n) => n.row_id === rowId), limit, offset);

export function historyList(r: MockRecords, kind: string | null, id: string | null, limit: number, offset: number): Listing<HistoryRow> {
  const all = r.history.filter((h) => (!kind || h.target_kind === kind) && (!id || h.target_id === id)).reverse();
  return page(all, limit, offset);
}

/** ASCII case folded, as the engine's `to_ascii_lowercase`: other letters are left as they are. */
const asciiFold = (text: string): string => text.replace(/[A-Z]/g, (c) => c.toLowerCase());

/**
 * The mock's own live record that candidate `c` names, which no recording can hold (the recorded case has no record, so
 * its `existing_id`s are all null): an IOC of its type and value; an account of its name and domain, else of its name
 * and no domain. ASCII case is ignored and the lowest id wins, as the engine names one (`name_existing`).
 */
function existingId(r: MockRecords, c: Candidate): number | null {
  const same = (a: string | null, b: string | null) => (a === null || b === null ? a === b : asciiFold(a) === asciiFold(b));
  const lowest = (found: Array<{ id: number }>) => (found.length === 0 ? null : Math.min(...found.map((x) => x.id)));
  if (c.kind !== "account") return lowest(r.iocs.filter((i) => !i.deleted && i.ioc_type === c.ioc_type && same(i.value, c.value)));
  const named = r.accounts.filter((a) => !a.deleted && same(a.name, c.value));
  return lowest(named.filter((a) => same(a.domain, c.domain))) ?? lowest(named.filter((a) => a.domain === null));
}

const sameKey = (a: CandidateKey | null, b: CandidateKey | null): boolean =>
  a === null || b === null
    ? a === b
    : a.kind === b.kind && a.ioc_type === b.ioc_type && a.value === b.value && a.domain === b.domain;

/**
 * A page of entry `entryId`'s candidates: the engine's own page for this `limit` and `after`, replayed from `recorded`
 * (one entry of `entry_candidates.json`), whatever evidence the mock's entry has. The mock reads no row for a candidate
 * and holds no rule for what one is, how they are ordered or where a page ends: `after` is looked up as it was recorded,
 * which is as the window sends it (the last candidate's `kind`, `ioc_type`, `value` and `domain` as they came), and a
 * page the recorder did not ask is refused, saying so. Only `existing_id` is the mock's (`existingId`).
 */
export function entryCandidates(
  r: MockRecords, recorded: RecordedCandidates, entryId: number, limit: number, after: CandidateKey | null,
): Listing<Candidate> {
  entryGet(r, entryId);
  const asked =
    recorded.pages.find((p) => p.limit === limit && sameKey(p.after, after)) ??
    fail("invalid", `the mock has no recorded page of ${limit} candidates of "${recorded.name}" after ${JSON.stringify(after)}`);
  return { items: asked.page.items.map((c) => ({ ...c, existing_id: existingId(r, c) })), truncated: asked.page.truncated };
}

/** Every IOC type in S4's order (the engine's `IocType::ALL`). */
const IOC_TYPE_ORDER: IocType[] = [
  "ip", "domain", "hostname", "url", "email", "md5", "sha1", "sha256", "file_name", "file_path", "registry_key", "service",
  "scheduled_task", "other",
];

/** Every IOC type with how many live IOCs it holds, 0 included. */
export const iocTypeCounts = (r: MockRecords): IocTypeCount[] =>
  IOC_TYPE_ORDER.map((t) => ({ ioc_type: t, count: r.iocs.filter((i) => !i.deleted && i.ioc_type === t).length }));

/** Cells whose text is the IOC's value, case ignored, across every row (S5's exact find). */
export function sightings(r: MockRecords, rows: Rows, id: number): Sightings {
  const ioc = r.iocs.find((i) => i.id === id && !i.deleted) ?? fail("not_found", `no ioc I-${id}`);
  const value = ioc.value.toLowerCase();
  const relations = new Map<string, number>();
  const hosts = new Set<string>();
  const times: string[] = [];
  let hits = 0;
  for (const [, facts] of rows.all()) {
    const n = facts.cells.filter(([, v]) => v !== null && v.toLowerCase() === value).length;
    if (n === 0) continue;
    hits += n;
    relations.set(facts.relation, (relations.get(facts.relation) ?? 0) + n);
    if (facts.host) hosts.add(facts.host);
    if (facts.time) times.push(facts.time);
  }
  times.sort();
  const first = times[0] ?? null;
  const last = times[times.length - 1] ?? null;
  return { hits, relations: [...relations].sort(), hosts: [...hosts].sort(), first, last, first_shown: inZone(first), last_shown: inZone(last) };
}

/** Account `id`'s 4624 and 4625 rows by host and `LogonType`, from the mock's `UserName`, `EventId` and `LogonType`. */
export function logonSummary(r: MockRecords, rows: Rows, id: number): LogonSummary {
  const account = r.accounts.find((a) => a.id === id && !a.deleted) ?? fail("not_found", `no account A-${id}`);
  const counts = new Map<string, LogonCount>();
  let unparsed = 0;
  for (const [, facts] of rows.all()) {
    if (facts.relation !== "mock_events") continue;
    const cell = (name: string) => facts.cells.find(([n]) => n === name)?.[1] ?? null;
    const event = cell("EventId");
    if (event !== "4624" && event !== "4625") continue;
    const type = Number(cell("LogonType"));
    if (!Number.isInteger(type)) {
      unparsed += 1;
      continue;
    }
    if (cell("UserName")?.toLowerCase() !== account.name.toLowerCase()) continue;
    const outcome = event === "4624" ? "success" : "failure";
    const key = `${facts.host}|${type}|${outcome}`;
    const c = counts.get(key) ?? {
      outcome, logon_type: type, host: facts.host, count: 0,
      filter: {
        and: [
          { column: "UserName", op: "eq", value: account.name, case_sensitive: false },
          { column: "EventId", op: "eq", value: event, case_sensitive: true },
          { column: "LogonType", op: "eq", value: String(type), case_sensitive: true },
          { column: "_triage_host", op: "eq", value: facts.host, case_sensitive: true },
        ],
      },
    };
    c.count += 1;
    counts.set(key, c);
  }
  const sorted = [...counts.values()].sort(
    (x, y) => String(x.host).localeCompare(String(y.host)) || x.logon_type - y.logon_type || (x.outcome === "success" ? -1 : 1),
  );
  return { rows: sorted, unparsed, source: "mock_events" };
}

// -------------------------------------------------------------------------------------------------------- writes

/**
 * A row's state, by the precedence of the engine's `ox.row_state`: evidence on a live analyst's or reviewed entry is
 * Malicious, else a stored Malicious flag is Malicious not on the Timeline, else evidence on an agent's unreviewed
 * entry is Agent: malicious, else a stored Suspicious mark; null for none.
 */
export function derivedMark(r: MockRecords, rowId: number): MarkState | null {
  let agent = false;
  for (const [entry, held] of r.evidence) {
    if (!held.some((e) => e.row_id === rowId)) continue;
    const e = r.entries.get(entry);
    if (!e) continue;
    if (!e.agent_added || e.status === "reviewed") return "malicious";
    agent = true;
  }
  const stored = r.stored.get(rowId)?.kind;
  if (stored === "malicious") return "malicious_flagged";
  if (agent) return "agent_malicious";
  return stored === "suspicious" ? "suspicious" : null;
}

/**
 * Who `derivedMark`'s mark is by, as `ox.row_state` names it: the creator of the lowest-numbered analyst's (or reviewed)
 * entry the row is evidence on; else the stored flag's holder; else the lowest-numbered agent entry's creator; else the
 * stored mark's holder. Null for an unmarked row.
 */
export function derivedMarkedBy(r: MockRecords, rowId: number): string | null {
  let analystEntry: StoredEntry | null = null;
  let agentEntry: StoredEntry | null = null;
  for (const [entry, held] of r.evidence) {
    if (!held.some((e) => e.row_id === rowId)) continue;
    const e = r.entries.get(entry);
    if (!e) continue;
    const analysts = !e.agent_added || e.status === "reviewed";
    if (analysts && (analystEntry === null || e.id < analystEntry.id)) analystEntry = e;
    if (agentEntry === null || e.id < agentEntry.id) agentEntry = e;
  }
  const stored = r.stored.get(rowId) ?? null;
  if (analystEntry) return analystEntry.created_by;
  if (stored?.kind === "malicious") return stored.by;
  if (agentEntry) return agentEntry.created_by;
  return stored?.by ?? null;
}

/** The rows that are evidence on `entry`. */
export const evidenceRows = (r: MockRecords, entry: number): number[] => (r.evidence.get(entry) ?? []).map((e) => e.row_id);

/** The live analyst's (or reviewed) entry row `rowId` is evidence on, which S and U refuse it for (S2). */
function analystHolder(r: MockRecords, rowId: number): number | null {
  for (const [entry, held] of r.evidence) {
    const e = r.entries.get(entry);
    if (e && (!e.agent_added || e.status === "reviewed") && held.some((x) => x.row_id === rowId)) return entry;
  }
  return null;
}

const detachThere = (entry: number) => `evidence on entry E-${entry}; detach it there`;

/**
 * S (`kind` "suspicious"), X (`"malicious"`) or U (`"clear"`) by an analyst, as the engine's table has it. S takes an
 * unmarked row, downgrades the analyst's own flag, and leaves another analyst's flag or mark unchanged with a reason
 * naming them; X replaces a Suspicious mark, is unchanged on a flag, and stores its flag under analyst evidence; U
 * removes either stored mark, and under evidence says the row stays Malicious.
 */
export function markSet(r: MockRecords, rows: Rows, ids: number[], kind: MarkKind | "clear", by: string): RowOutcome[] {
  return ids.map((row_id) => {
    if (!rows.facts(row_id)) return { row_id, done: false, reason: `no row ${row_id}` };
    const holder = analystHolder(r, row_id);
    const existing = r.stored.get(row_id);
    if (kind === "clear") {
      if (!existing) return holder !== null ? { row_id, done: false, reason: detachThere(holder) } : { row_id, done: true, reason: null };
      r.stored.delete(row_id);
      const reason = holder !== null ? `cleared the ${existing.kind} mark stored under it; still Malicious as ${detachThere(holder)}` : null;
      return { row_id, done: true, reason };
    }
    if (kind === "suspicious" && holder !== null) return { row_id, done: false, reason: detachThere(holder) };
    if (!existing || (kind === "malicious" && existing.kind === "suspicious")) {
      r.stored.set(row_id, { kind, by });
      return { row_id, done: true, reason: null };
    }
    // The caller's own mark of this kind asked again: a quiet no-op, as the engine (`MarkBatch::mark`).
    if (existing.kind === kind && existing.by === by) return { row_id, done: true, reason: null };
    if (kind === "malicious") return { row_id, done: true, reason: `already marked Malicious by ${existing.by}` };
    // S over a stored mark: the analyst's own flag is downgraded; anything else stays its setter's.
    if (existing.kind === "malicious" && existing.by === by) {
      r.stored.set(row_id, { kind, by });
      return { row_id, done: true, reason: null };
    }
    const what = existing.kind === "malicious" ? "Malicious " : "";
    return { row_id, done: true, reason: `already marked ${what}by ${existing.by}` };
  });
}

export function tagRows(r: MockRecords, rows: Rows, ids: number[], tag: string, by: string, add: boolean): RowOutcome[] {
  return ids.map((row_id) => {
    if (!rows.facts(row_id)) return { row_id, done: false, reason: `no row ${row_id}` };
    const tags = r.tags.get(row_id) ?? new Map<string, string>();
    if (add) tags.set(tag.toLowerCase(), by);
    else tags.delete(tag.toLowerCase());
    r.tags.set(row_id, tags);
    return { row_id, done: true, reason: null };
  });
}

export function noteAdd(r: MockRecords, rows: Rows, rowId: number, text: string, by: string): Note {
  if (!rows.facts(rowId)) fail("not_found", `no row ${rowId}`);
  const note = { id: r.next.note++, row_id: rowId, text, written_by: by, written_at: NOW };
  r.notes.push(note);
  addHistory(r, by, "note", String(note.id), "note_add");
  return note;
}

export function noteDelete(r: MockRecords, id: number, by: string): void {
  if (!r.notes.some((n) => n.id === id)) fail("not_found", `no note ${id}`);
  r.notes = r.notes.filter((n) => n.id !== id);
  addHistory(r, by, "note", String(id), "note_delete");
}

const changeOf = (c: TextChange | null, old: string | null): string | null =>
  c === null ? old : c === "clear" ? null : c.set;

function applyChanges(e: StoredEntry, c: EntryChanges, by: string): void {
  if (c.title !== null) e.title = c.title;
  if (c.description !== null) e.description = c.description;
  if (c.time !== null) {
    e.time = changeOf(c.time, e.time);
    e.time_source = e.time === null ? null : "typed";
    e.needs_time = e.time === null;
  }
  e.tactic = changeOf(c.tactic, e.tactic);
  if (c.technique_ids !== null) e.technique_ids = [...new Set(c.technique_ids)];
  e.modified_by = by;
  e.modified_at = NOW;
}

export function entryNew(r: MockRecords, c: EntryChanges, by: string): Entry {
  if (c.title === null || c.title.trim() === "") return fail("invalid", "an entry needs a title");
  const e = entryBase(r.next.entry++, c.title, by, null, null);
  applyChanges(e, c, by);
  r.entries.set(e.id, e);
  addHistory(r, by, "entry", String(e.id), "entry_create");
  return shownEntry(r, e);
}

export function entryEdit(r: MockRecords, id: number, c: EntryChanges, by: string): Entry {
  const e = r.entries.get(id) ?? fail("not_found", `no entry E-${id}`);
  applyChanges(e, c, by);
  addHistory(r, by, "entry", String(id), "entry_edit");
  return shownEntry(r, e);
}

export function entryStatus(r: MockRecords, id: number, status: EntryStatus, by: string): Entry {
  const e = r.entries.get(id) ?? fail("not_found", `no entry E-${id}`);
  if (status === "reviewed" && e.time === null) fail("refused", `E-${id} needs a time before it can be reviewed`);
  e.status = status;
  e.reviewed_by = status === "reviewed" ? by : null;
  addHistory(r, by, "entry", String(id), "entry_status");
  return shownEntry(r, e);
}

export function entryDelete(r: MockRecords, id: number, by: string): void {
  if (!r.entries.delete(id)) fail("not_found", `no entry E-${id}`);
  r.links = r.links.filter((l) => l.entry !== id);
  addHistory(r, by, "entry", String(id), "entry_delete");
}

export function promote(r: MockRecords, rows: Rows, ids: number[], by: string): PromoteOutcome[] {
  return ids.map((row_id) => {
    if (!rows.facts(row_id)) return { row_id, entry_id: null, created: false, reason: `no row ${row_id}` };
    for (const [entry, held] of r.evidence) {
      if (r.entries.has(entry) && held.some((e) => e.row_id === row_id)) return { row_id, entry_id: entry, created: false, reason: null };
    }
    const entry = attachNew(r, rows, by, row_id);
    addHistory(r, by, "entry", String(entry), "entry_create");
    return { row_id, entry_id: entry, created: true, reason: null };
  });
}

export function attachRows(r: MockRecords, rows: Rows, entry: number, ids: number[], by: string): RowOutcome[] {
  entryGet(r, entry);
  return ids.map((row_id) =>
    attach(r, rows, by, entry, row_id) ? { row_id, done: true, reason: null } : { row_id, done: false, reason: `no row ${row_id}` },
  );
}

export function detach(r: MockRecords, entry: number, rowId: number, by: string): void {
  entryGet(r, entry);
  const held = r.evidence.get(entry) ?? [];
  if (!held.some((e) => e.row_id === rowId)) fail("not_found", `row ${rowId} is not evidence on E-${entry}`);
  r.evidence.set(entry, held.filter((e) => e.row_id !== rowId));
  addHistory(r, by, "evidence", `${entry}:${rowId}`, "evidence_detach");
}

export function recordUpsert(r: MockRecords, spec: RecordSpec, by: string): CaseRecord {
  const { kind, ...fields } = spec;
  const all = (kind === "host" ? r.hosts : kind === "account" ? r.accounts : r.iocs) as StoredRecord[];
  if (fields.id === null) {
    const id = r.next[kind]++;
    const seen = kind === "host" ? {} : { hosts_seen: [] };
    all.push({ ...recordBase(id, by, by.startsWith("agent:") ? "unreviewed" : "reviewed"), ...seen, ...fields, id } as StoredRecord);
    addHistory(r, by, kind, String(id), `${kind}_create`);
    return recordGet(r, kind, id);
  }
  const old = stored(r, kind, fields.id);
  Object.assign(old, fields, { modified_by: by, modified_at: NOW });
  addHistory(r, by, kind, String(fields.id), `${kind}_edit`);
  return recordGet(r, kind, fields.id);
}

export function recordDelete(r: MockRecords, kind: RecordKind, id: number, by: string): void {
  const x = stored(r, kind, id);
  if (x.deleted) fail("refused", `${kind} ${id} was deleted`);
  x.deleted = true;
  r.links = r.links.filter((l) => !(l.kind === kind && l.id === id));
  addHistory(r, by, kind, String(id), `${kind}_delete`);
}

export function recordMerge(r: MockRecords, kind: RecordKind, from: number, into: number, by: string): void {
  if (from === into) fail("invalid", "a record is not merged into itself");
  stored(r, kind, into);
  const x = stored(r, kind, from);
  for (const l of r.links.filter((l) => l.kind === kind && l.id === from)) link(r, l.entry, kind, into, by);
  r.links = r.links.filter((l) => !(l.kind === kind && l.id === from));
  x.deleted = true;
  addHistory(r, by, kind, String(from), `${kind}_merge`);
}

export function recordStatus(r: MockRecords, kind: RecordKind, id: number, status: RecordStatus, by: string): void {
  stored(r, kind, id).status = status;
  addHistory(r, by, kind, String(id), `${kind}_status`);
}

export function recordLink(r: MockRecords, entry: number, kind: RecordKind, id: number, by: string, add: boolean): void {
  entryGet(r, entry);
  stored(r, kind, id);
  if (add) return link(r, entry, kind, id, by);
  if (!r.links.some((l) => l.entry === entry && l.kind === kind && l.id === id)) fail("not_found", `E-${entry} is not linked to ${kind} ${id}`);
  r.links = r.links.filter((l) => !(l.entry === entry && l.kind === kind && l.id === id));
  addHistory(r, by, "link", `entry_${kind}:${entry}:${id}`, "link_remove");
}

/** Rows an export writes: every live entry and record. */
export const exportRows = (r: MockRecords): number =>
  r.entries.size + liveRecords(r, "host").length + liveRecords(r, "account").length + liveRecords(r, "ioc").length;
