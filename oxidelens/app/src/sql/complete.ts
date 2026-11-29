// What the editor completes: the names `schema_describe` gave, nothing else. The relations first, then the columns of
// every relation the text names. The front end holds no SQL rules: a relation is "named" when its name occurs in the
// text as a whole word (ASCII case ignored, as DuckDB resolves names), which may over-offer a column, never invent one.
import type { Completion, CompletionContext, CompletionResult, CompletionSource } from "@codemirror/autocomplete";
import type { SchemaRelation } from "../contract/generated/SchemaRelation";

/** How a relation is named in a query: a case table with its `ox` schema, a relation's view by its name alone. */
export const relationName = (r: Pick<SchemaRelation, "schema" | "name">): string => (r.schema === "ox" ? `ox.${r.name}` : r.name);

/** `name` as a quoted identifier: `"` around it, any `"` in it doubled. */
export const quoteIdent = (name: string): string => `"${name.replaceAll('"', '""')}"`;

/** A relation as the schema sidebar inserts it: every part quoted. */
export const quotedRelation = (r: Pick<SchemaRelation, "schema" | "name">): string =>
  r.schema === "ox" ? `${quoteIdent("ox")}.${quoteIdent(r.name)}` : quoteIdent(r.name);

/** A name that needs no quotes: letters, digits and `_`, not starting with a digit. Anything else is put in quoted. */
const PLAIN = /^[A-Za-z_][A-Za-z0-9_]*$/;
const applied = (name: string) => (PLAIN.test(name) ? name : quoteIdent(name));

const RELATIONS = { name: "relations", rank: 0 };

/** Whether `text` holds `name` as a whole word (not inside a longer name), ASCII case ignored. */
function names(text: string, name: string): boolean {
  const hay = text.toLowerCase();
  const needle = name.toLowerCase();
  const word = (ch: string | undefined) => ch !== undefined && /[A-Za-z0-9_]/.test(ch);
  for (let at = hay.indexOf(needle); at >= 0; at = hay.indexOf(needle, at + 1)) {
    if (!word(hay[at - 1]) && !word(hay[at + needle.length])) return true;
  }
  return false;
}

/** The completion source over `relations` (`schema_describe`'s items, in its order). */
export function schemaCompletion(relations: readonly SchemaRelation[]): CompletionSource {
  return (context: CompletionContext): CompletionResult | null => {
    const word = context.matchBefore(/[A-Za-z0-9_.]*/);
    if (!context.explicit && (word === null || word.from === word.to)) return null;
    const text = context.state.doc.toString();
    const options: Completion[] = relations.map((r) => ({
      label: relationName(r),
      apply: r.schema === "ox" ? `ox.${applied(r.name)}` : applied(r.name),
      type: r.kind === "table" ? "class" : "type",
      detail: r.rows === null ? undefined : r.rows.toLocaleString("en-US"),
      boost: 1,
      section: RELATIONS,
    }));
    relations.forEach((r, i) => {
      // An `ox` table is named with its schema; a relation's view by its own name.
      if (!names(text, r.schema === "ox" ? `ox.${r.name}` : r.name)) return;
      const section = { name: `columns of ${relationName(r)}`, rank: 1 + i };
      for (const c of r.columns) {
        options.push({ label: c.name, apply: applied(c.name), type: "property", detail: c.sql_type, boost: 0, section });
      }
    });
    return { from: word?.from ?? context.pos, options, validFor: /^[A-Za-z0-9_.]*$/ };
  };
}
