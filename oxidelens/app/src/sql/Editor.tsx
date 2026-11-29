// The SQL editor: CodeMirror 6 with SQL highlighting, completion from the case's schema (`complete.ts`), Ctrl+Enter to
// run, and the check's error underlined at the position the engine gave. The editor owns its text while the tab lives;
// the tab hears every change through `onChange` and reaches the editor through the handle (insert at the cursor, replace
// the whole text, focus).
//
// Everything is bundled: no part of CodeMirror is fetched at run time.
import { autocompletion, closeBrackets, closeBracketsKeymap, completionKeymap } from "@codemirror/autocomplete";
import { defaultKeymap, history, historyKeymap, indentWithTab } from "@codemirror/commands";
import { sql } from "@codemirror/lang-sql";
import { bracketMatching, defaultHighlightStyle, HighlightStyle, syntaxHighlighting } from "@codemirror/language";
import { Compartment, EditorState, Prec, StateEffect, StateField, type Extension } from "@codemirror/state";
import { Decoration, EditorView, keymap, placeholder, type DecorationSet } from "@codemirror/view";
import { forwardRef, useEffect, useImperativeHandle, useRef, type ReactNode } from "react";
import type { SchemaRelation } from "../contract/generated/SchemaRelation";
import { schemaCompletion } from "./complete";

export interface EditorHandle {
  /** Puts `text` in place of the selection (at the cursor) and gives the editor focus. */
  insert(text: string): void;
  /** Puts `text` in place of the whole text, the cursor at its start, and gives the editor focus (a notebook query loaded). */
  replace(text: string): void;
  focus(): void;
}

/**
 * CodeMirror's own highlight style, its colours swapped for the theme's tokens (the default's are for a light page). The
 * tags are the default's, so no other package is needed to name them.
 */
const TOKEN_OF: Record<string, string> = {
  "#708": "var(--accent-text)", // keywords
  "#a11": "var(--ok)", // strings
  "#164": "var(--suspicious-text, var(--suspicious))", // numbers, atoms
  "#219": "var(--accent-text)", // names that are defined
  "#00f": "var(--text)", // variables
  "#30a": "var(--in-progress)", // builtins
  "#085": "var(--in-progress)", // types
  "#167": "var(--text-2)",
  "#256": "var(--text-2)",
  "#00c": "var(--text-2)",
  "#e40": "var(--text-2)",
  "#940": "var(--faint)", // comments
  "#f00": "var(--danger)", // invalid
};
const highlight = HighlightStyle.define(
  defaultHighlightStyle.specs.map((s) => ({ ...s, color: s.color === undefined ? undefined : (TOKEN_OF[s.color] ?? "var(--text)") })),
);

const theme = EditorView.theme({
  "&": { height: "100%", color: "var(--text)", backgroundColor: "var(--bg)", font: "var(--cell-font)" },
  ".cm-content": { caretColor: "var(--text)", fontFamily: "var(--font-mono)" },
  ".cm-scroller": { fontFamily: "var(--font-mono)", lineHeight: "1.6" },
  "&.cm-focused": { outline: "none" },
  "&.cm-focused .cm-cursor": { borderLeftColor: "var(--text)" },
  "&.cm-focused .cm-selectionBackground, .cm-selectionBackground, ::selection": { backgroundColor: "var(--accent-soft)" },
  ".cm-sql-error": { textDecoration: "underline wavy var(--danger)", textUnderlineOffset: "3px" },
  ".cm-tooltip": { backgroundColor: "var(--raised)", color: "var(--text)", border: "1px solid var(--line-strong)" },
  ".cm-tooltip-autocomplete > ul > li[aria-selected]": { backgroundColor: "var(--accent-soft)", color: "var(--text)" },
  ".cm-completionDetail": { color: "var(--muted)", marginLeft: "8px" },
  ".cm-completionSection": { color: "var(--muted)" },
});

/** The error's range in the text, as the check gave it; null for none. */
const setError = StateEffect.define<{ from: number; to: number } | null>();
const errorMark = Decoration.mark({ class: "cm-sql-error" });
const errorField = StateField.define<DecorationSet>({
  create: () => Decoration.none,
  update(marks, tr) {
    for (const e of tr.effects) {
      if (e.is(setError)) return e.value === null ? Decoration.none : Decoration.set([errorMark.range(e.value.from, e.value.to)]);
    }
    // The check was of the text before this change: its mark goes with it until the next check speaks.
    return tr.docChanged ? Decoration.none : marks;
  },
  provide: (f) => EditorView.decorations.from(f),
});

/** The UTF-16 offset in `text` of the character (code point) at `at`, as DuckDB counts them. */
function utf16At(text: string, at: number): number {
  let i = 0;
  for (let n = 0; n < at && i < text.length; n++) i += (text.codePointAt(i) ?? 0) > 0xffff ? 2 : 1;
  return i;
}

/** The range to underline for an error at character `at`: the word there, else that one character (the last, past the end). */
function errorRange(state: EditorState, at: number): { from: number; to: number } | null {
  const len = state.doc.length;
  if (len === 0) return null;
  const pos = Math.min(utf16At(state.doc.toString(), at), len);
  const word = state.wordAt(pos);
  if (word !== null && word.from < word.to) return { from: word.from, to: word.to };
  return pos >= len ? { from: len - 1, to: len } : { from: pos, to: pos + 1 };
}

export interface EditorProps {
  initial: string;
  /** What the analyst types; the screen reader's name of the editor. */
  label: string;
  schema: readonly SchemaRelation[];
  /**
   * The check's error: at a character position (code points from 0) of the text it checked. Drawn only while the editor
   * holds that text; a new object for each check, so the same position checked again is drawn again.
   */
  error: { at: number; text: string } | null;
  onChange(text: string): void;
  onRun(): void;
}

const Editor = forwardRef<EditorHandle, EditorProps>(function Editor({ initial, label, schema, error, onChange, onRun }, ref): ReactNode {
  const host = useRef<HTMLDivElement>(null);
  const view = useRef<EditorView | null>(null);
  const completion = useRef(new Compartment());
  const handlers = useRef({ onChange, onRun });
  useEffect(() => {
    handlers.current = { onChange, onRun };
  });
  const firstText = useRef(initial);
  const firstSchema = useRef(schema);

  useEffect(() => {
    const extensions: Extension[] = [
      // Ctrl+Enter (Cmd+Enter on a Mac) runs, ahead of the default keymap's "insert a blank line".
      Prec.highest(keymap.of([{ key: "Mod-Enter", run: () => (handlers.current.onRun(), true) }])),
      history(),
      closeBrackets(),
      bracketMatching(),
      keymap.of([...closeBracketsKeymap, ...defaultKeymap, ...historyKeymap, ...completionKeymap, indentWithTab]),
      sql(),
      syntaxHighlighting(highlight),
      completion.current.of(autocompletion({ override: [schemaCompletion(firstSchema.current)], icons: false })),
      errorField,
      theme,
      EditorView.lineWrapping,
      placeholder("SELECT … — Ctrl+Enter runs"),
      EditorView.contentAttributes.of({ "aria-label": label, "aria-multiline": "true", spellcheck: "false" }),
      EditorView.updateListener.of((u) => {
        if (u.docChanged) handlers.current.onChange(u.state.doc.toString());
      }),
    ];
    const v = new EditorView({ parent: host.current!, state: EditorState.create({ doc: firstText.current, extensions }) });
    view.current = v;
    return () => {
      v.destroy();
      view.current = null;
    };
  }, [label]);

  // A new schema: completion offers its names from now on.
  useEffect(() => {
    view.current?.dispatch({
      effects: completion.current.reconfigure(autocompletion({ override: [schemaCompletion(schema)], icons: false })),
    });
  }, [schema]);

  // The check's error, placed in the text it was checked on; none once the text moved on.
  useEffect(() => {
    const v = view.current;
    if (!v) return;
    const holds = error !== null && v.state.doc.toString() === error.text;
    v.dispatch({ effects: setError.of(holds ? errorRange(v.state, error.at) : null) });
  }, [error]);

  useImperativeHandle(ref, () => ({
    insert(text: string) {
      const v = view.current;
      if (!v) return;
      v.dispatch(v.state.replaceSelection(text), { scrollIntoView: true, userEvent: "input" });
      v.focus();
    },
    replace(text: string) {
      const v = view.current;
      if (!v) return;
      v.dispatch({ changes: { from: 0, to: v.state.doc.length, insert: text }, selection: { anchor: 0 }, scrollIntoView: true, userEvent: "input" });
      v.focus();
    },
    focus() {
      view.current?.focus();
    },
  }), []);

  return <div ref={host} className="sql-editor" />;
});

export default Editor;
