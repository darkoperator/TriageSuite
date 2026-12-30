// Reading a terminal recording. No imports, so that `npm test` can load it.

export interface CastLine {
  at: number;
  text: string;
}

/**
 * The lines of an asciicast v2 recording with the time each was complete. An event can end anywhere, also inside a line
 * or its line end; a last line without a line end is complete with its last event.
 */
export function readCast(raw: string): CastLine[] {
  const lines: CastLine[] = [];
  let at = 0;
  let unfinished = "";
  const add = (text: string) => {
    if (text) lines.push({ at, text });
  };
  for (const event of raw.trim().split("\n").slice(1)) {
    const [time, kind, output] = JSON.parse(event) as [number, string, string];
    if (kind !== "o") continue;
    at = time;
    // More than one carriage return: record.mjs adds one to a line feed whose own is in the event before.
    const parts = (unfinished + output).split(/\r*\n/);
    unfinished = parts.pop()!;
    parts.forEach(add);
  }
  add(unfinished.replace(/\r+$/, ""));
  return lines;
}

/** The parts of a line such as "✔ EvtxTriage 12 parsed"; none if the line is not of that form. */
export function statusLine(text: string): { mark: string; name: string; rest: string } | undefined {
  const found = /^([✔✘]) (\S+)(.*)$/.exec(text);
  return found ? { mark: found[1], name: found[2], rest: found[3] } : undefined;
}
