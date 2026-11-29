// The SQL tab's schema sidebar (screen 05, left): the case's relations with their stored row counts, each opening to its
// columns (type, `utc` where the catalog says its time is UTC, the comment as a tooltip and in the note at the bottom),
// then the case's own tables, which a query may read but never change. A click on a name puts it, quoted, at the
// editor's cursor. Everything shown is `schema_describe`'s answer; a list the engine cut says so.
import { useState, type ReactNode } from "react";
import type { SchemaListing } from "../contract/generated/SchemaListing";
import type { SchemaRelation } from "../contract/generated/SchemaRelation";
import { displaySafe } from "../text";
import { quotedRelation, quoteIdent, relationName } from "./complete";

const fmt = (n: number) => n.toLocaleString("en-US");

/** What the note at the bottom explains: a name and its comment. */
interface Note {
  name: string;
  comment: string;
}

function RelationItem({
  relation, open, search, onToggle, onInsert, onNote,
}: {
  relation: SchemaRelation;
  open: boolean;
  /** The search, lower-cased; "" for none. A match on a column shows the matching columns. */
  search: string;
  onToggle(): void;
  onInsert(text: string): void;
  onNote(note: Note | null): void;
}): ReactNode {
  const name = relationName(relation);
  const columns = search === "" || name.toLowerCase().includes(search)
    ? relation.columns
    : relation.columns.filter((c) => c.name.toLowerCase().includes(search));
  const shown = open || (search !== "" && columns.length < relation.columns.length);
  const note = (n: string, comment: string | null) => () => onNote(comment === null ? null : { name: n, comment });
  return (
    <li className="sql-rel">
      <div className="sql-rel-line">
        <button type="button" className="sql-twist" aria-label={`columns of ${displaySafe(name)}`} aria-expanded={shown} onClick={onToggle}>
          {shown ? "▾" : "▸"}
        </button>
        <button
          type="button"
          className="sql-name"
          aria-label={`insert ${displaySafe(name)}`}
          title={relation.comment === null ? undefined : displaySafe(relation.comment)}
          onFocus={note(name, relation.comment)}
          onMouseEnter={note(name, relation.comment)}
          onClick={() => onInsert(quotedRelation(relation))}
        >
          {displaySafe(name)}
        </button>
        <span className="sql-count">{relation.rows === null ? "" : fmt(relation.rows)}</span>
      </div>
      {shown && (
        <ul className="sql-cols" role="list" aria-label={`Columns of ${displaySafe(name)}`}>
          {columns.map((c) => (
            <li key={c.name}>
              <button
                type="button"
                className="sql-col"
                aria-label={`insert ${displaySafe(c.name)}`}
                title={c.comment === null ? undefined : displaySafe(c.comment)}
                onFocus={note(c.name, c.comment)}
                onMouseEnter={note(c.name, c.comment)}
                onClick={() => onInsert(quoteIdent(c.name))}
              >
                <span className="sql-col-name">{displaySafe(c.name)}</span>
                <span className="sql-col-type">
                  {displaySafe(c.sql_type)}
                  {c.time_semantics === "utc" && <span className="sql-utc"> utc</span>}
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
    </li>
  );
}

export default function Schema({
  listing, error, onInsert,
}: {
  /** The engine's schema; null while it is read. */
  listing: SchemaListing | null;
  error: string | null;
  onInsert(text: string): void;
}): ReactNode {
  const [search, setSearch] = useState("");
  const [open, setOpen] = useState<ReadonlySet<string>>(() => new Set());
  const [note, setNote] = useState<Note | null>(null);
  const needle = search.trim().toLowerCase();
  const matches = (r: SchemaRelation) =>
    needle === "" || relationName(r).toLowerCase().includes(needle) || r.columns.some((c) => c.name.toLowerCase().includes(needle));
  const items = (listing?.items ?? []).filter(matches);
  const toggle = (key: string) =>
    setOpen((cur) => {
      const next = new Set(cur);
      if (!next.delete(key)) next.add(key);
      return next;
    });
  const list = (relations: SchemaRelation[], label: string) => (
    <ul className="sql-rels" role="list" aria-label={label}>
      {relations.map((r) => {
        const key = `${r.schema}.${r.name}`;
        return (
          <RelationItem
            key={key} relation={r} open={open.has(key)} search={needle} onToggle={() => toggle(key)} onInsert={onInsert} onNote={setNote}
          />
        );
      })}
    </ul>
  );
  const relations = items.filter((r) => r.schema !== "ox");
  const caseTables = items.filter((r) => r.schema === "ox");

  return (
    <aside className="sql-schema" aria-label="Schema">
      <p className="sql-schema-head">schema · click to insert</p>
      <input
        type="search"
        className="sql-search"
        aria-label="Find a table or column"
        placeholder="find a table or column"
        spellCheck={false}
        value={search}
        onChange={(e) => setSearch(e.target.value)}
      />
      {error !== null && <p role="alert" className="sql-error">{displaySafe(error)}</p>}
      {listing === null && error === null && <p className="sql-faint">Reading the schema…</p>}
      {listing !== null && (
        <>
          {list(relations, "Relations")}
          {listing.truncated && (
            <p className="sql-faint">{`The first ${fmt(listing.items.filter((r) => r.schema !== "ox").length)} of ${fmt(listing.total)} relations are listed.`}</p>
          )}
          <p className="sql-schema-head">case tables · read-only here</p>
          {list(caseTables, "Case tables")}
          {needle !== "" && items.length === 0 && <p className="sql-faint">{`Nothing listed is named like “${displaySafe(search)}”.`}</p>}
        </>
      )}
      <p className="sql-note" aria-live="polite">
        {note === null ? "Point at a name to see what it holds." : `${displaySafe(note.name)} — ${displaySafe(note.comment)}`}
      </p>
    </aside>
  );
}
