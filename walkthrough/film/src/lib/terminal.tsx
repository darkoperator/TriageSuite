import { Line, Node, Rect, Txt } from "@motion-canvas/2d";
import { createRef, createSignal, easeOutCubic, linear, waitFor, type ThreadGenerator } from "@motion-canvas/core";
import { MONO_FONT, STAGE, UI_FONT, token } from "./theme";

/** A piece of a terminal line in one colour. */
export interface Run {
  text: string;
  color: string;
  bold?: boolean;
}

const SIZE = 26;
/** JetBrains Mono's characters are 0.6 em wide. */
const ADVANCE = 0.6;
const ROW = 34;
const PAD = 28;
const HEAD = 48;
const MARGIN = 10;
export const COLUMNS = Math.floor((STAGE.width - 2 * PAD) / (SIZE * ADVANCE));
const ROWS = Math.floor((STAGE.height - HEAD - 2 * MARGIN) / ROW);

/** ✔ and ✘ are in none of the film's fonts, so they are drawn. */
function mark(char: string, x: number, size: number, color: string): Node {
  const u = size * 0.3;
  const strokes: [number, number][][] =
    char === "✔"
      ? [[[-u, 0], [-u * 0.3, u * 0.75], [u, -u * 0.85]]]
      : [[[-u * 0.8, -u * 0.8], [u * 0.8, u * 0.8]], [[u * 0.8, -u * 0.8], [-u * 0.8, u * 0.8]]];
  return (
    <Node x={x + (size * ADVANCE) / 2}>
      {strokes.map((points) => (
        <Line points={points} stroke={color} lineWidth={size * 0.15} lineCap="round" lineJoin="round" />
      ))}
    </Node>
  ) as Node;
}

/** One line of monospaced text from x = 0, each run at its own column so that box characters meet exactly. */
export function monoLine(runs: Run[], size = SIZE): Node {
  const line = (<Node />) as Node;
  let column = 0;
  for (const { text, color, bold } of runs) {
    // Motion Canvas collapses repeated spaces, so every word goes to its own column.
    for (const part of text.split(/([✔✘]| +)/)) {
      if (!part) continue;
      const x = column * size * ADVANCE;
      if (/^[✔✘]$/.test(part)) line.add(mark(part, x, size, color));
      else if (part.trim()) {
        line.add(
          <Txt
            text={part}
            x={x}
            offset={[-1, 0]}
            fill={color}
            fontFamily={MONO_FONT}
            fontWeight={bold ? 700 : 400}
            fontSize={size}
            lineHeight={size * 1.32}
            // Any spacing turns the font's ligatures off: "->" stays the two characters that were printed.
            letterSpacing={0.001}
          />,
        );
      }
      column += [...part].length;
    }
  }
  return line;
}

/** Break a line at the terminal's edge, as a terminal does; what is past `rows` rows is cut. */
export function wrap(runs: Run[], rows: number): Run[][] {
  const lines: Run[][] = [[]];
  let room = COLUMNS;
  for (const run of runs) {
    let rest = [...run.text];
    while (rest.length) {
      if (room === 0) {
        if (lines.length === rows) return lines;
        lines.push([]);
        room = COLUMNS;
      }
      const part = rest.slice(0, room);
      rest = rest.slice(part.length);
      room -= part.length;
      lines.at(-1)!.push({ ...run, text: part.join("") });
    }
  }
  return lines;
}

/** A terminal window that fills the stage and scrolls when it is full. */
export class Terminal {
  readonly node: Node;
  private readonly frame = createRef<Rect>();
  private readonly body = createRef<Node>();
  private readonly scrolled = createSignal(0);
  private count = 0;

  constructor(title: string, { visible = false } = {}) {
    const top = -STAGE.height / 2 + HEAD + MARGIN + ROW / 2;
    this.node = (
      <Rect ref={this.frame} {...STAGE} radius={14} clip fill={token("--surface")} opacity={visible ? 1 : 0}>
        <Rect y={HEAD / 2} width={STAGE.width} height={STAGE.height - HEAD} clip>
          <Node ref={this.body} x={-STAGE.width / 2 + PAD} y={() => top - HEAD / 2 - this.scrolled() * ROW} />
        </Rect>
        <Rect y={(HEAD - STAGE.height) / 2} width={STAGE.width} height={HEAD} fill={token("--raised")} />
        <Txt
          text={title}
          x={-STAGE.width / 2 + PAD}
          y={(HEAD - STAGE.height) / 2}
          offset={[-1, 0]}
          fill={token("--muted")}
          fontFamily={UI_FONT}
          fontWeight={600}
          fontSize={24}
        />
        <Rect width={STAGE.width} height={STAGE.height} radius={14} stroke={token("--line-strong")} lineWidth={3} />
      </Rect>
    ) as Node;
  }

  *appear(seconds = 0.35): ThreadGenerator {
    yield* this.frame().opacity(1, seconds);
  }

  /** Print a line; returns its row. */
  print(runs: Run[]): number {
    const line = monoLine(runs);
    line.y(this.count * ROW);
    this.body().add(line);
    this.count += 1;
    if (this.count > ROWS) this.scrolled(this.count - ROWS);
    return this.count - 1;
  }

  /** Type a command after a prompt. A long one wraps, and is cut after `rows` rows. */
  *type(runs: Run[], seconds: number, rows = 1): ThreadGenerator {
    const lines = wrap([{ text: "> ", color: token("--faint") }, ...runs], rows);
    const lengths = lines.map((line) => line.reduce((total, run) => total + [...run.text].length, 0));
    const total = lengths.reduce((a, b) => a + b, 0);
    for (const [index, line] of lines.entries()) {
      const row = this.print(line);
      // A cover in the ground's colour gives way from left to right: the text appears as if typed.
      const cover = createRef<Rect>();
      const width = STAGE.width;
      this.body().add(
        <Rect ref={cover} offset={[-1, 0]} y={row * ROW} width={width} height={ROW} fill={token("--surface")} />,
      );
      const end = lengths[index] * SIZE * ADVANCE;
      yield* cover().x(end, (seconds * lengths[index]) / total, linear);
      cover().remove();
    }
  }

  /** Draw a box around rows that are on screen. */
  *outline(first: number, last: number, color: `--${string}`, columns = 60): ThreadGenerator {
    const rect = createRef<Rect>();
    this.body().add(
      <Rect
        ref={rect}
        x={-10}
        y={((first + last) / 2) * ROW}
        offset={[-1, 0]}
        width={columns * SIZE * ADVANCE + 20}
        height={(last - first + 1) * ROW}
        radius={6}
        stroke={token(color)}
        lineWidth={4}
        end={0}
      />,
    );
    yield* rect().end(1, 0.4, easeOutCubic);
  }
}

export interface CastLine {
  at: number;
  text: string;
}

/** The lines of an asciicast v2 recording with the time each was printed. */
export function readCast(raw: string): CastLine[] {
  return raw
    .trim()
    .split("\n")
    .slice(1)
    .map((event) => JSON.parse(event) as [number, string, string])
    .filter(([, kind]) => kind === "o")
    .flatMap(([at, , text]) => text.split("\r\n").filter(Boolean).map((line) => ({ at, text: line })));
}

/** A colour for each kind of line TriageSuite prints; the words stay as recorded. */
function tint(text: string): Run[] {
  const [first] = text;
  if (first === "✔" || first === "✘") {
    const color = token(first === "✔" ? "--ok" : "--danger");
    const [, name, rest] = /^. (\S+)(.*)$/.exec(text)!;
    return [
      { text: `${first} `, color },
      { text: name, color: token("--text") },
      { text: rest, color: first === "✔" ? token("--muted") : color },
    ];
  }
  if (text.includes("WARNING")) return [{ text, color: token("--suspicious") }];
  return [{ text, color: token("--accent-text") }];
}

/** Print a recording in `seconds`, its waits shortened alike. Returns the rows of the lines that say something failed. */
export function* playCast(terminal: Terminal, lines: CastLine[], seconds: number, failed: number[]): ThreadGenerator {
  // No wait counts for more than a second, and lines printed together still come one after the other.
  const waits = lines.map((line, i) => Math.min(1, Math.max(0.12, i ? line.at - lines[i - 1].at : 0)));
  const total = waits.reduce((a, b) => a + b, 0);
  for (const [index, line] of lines.entries()) {
    yield* waitFor((waits[index] / total) * seconds);
    const row = terminal.print(wrap(tint(line.text), 1)[0]);
    if (line.text.startsWith("✘")) failed.push(row);
  }
}

