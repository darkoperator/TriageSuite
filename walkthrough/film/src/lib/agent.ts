// The agent's commands and the answers it got, as recorded in walkthrough/case/agent-terminal.json.
import recorded from "../../../case/agent-terminal.json";
import type { Run } from "./terminal";
import { token } from "./theme";

/** The recorded command that starts with these words, coloured, and its answer. */
export function agentCommand(...start: string[]): { command: Run[]; answer: Run[] } {
  const found = recorded.find(({ argv }) => start.every((word, index) => argv[index] === word));
  if (!found) throw new Error(`the agent never ran ${start.join(" ")}`);
  const command: Run[] = [{ text: "oxidelens", color: token("--agent") }];
  for (const word of found.argv) {
    const quoted = /[\s;]/.test(word);
    const color = token(quoted ? "--text" : word.startsWith("--") ? "--muted" : "--text-2");
    command.push({ text: quoted ? ` "${word}"` : ` ${word}`, color });
  }
  return { command, answer: [{ text: found.answer.replace(/\s+/g, " "), color: token("--faint") }] };
}
