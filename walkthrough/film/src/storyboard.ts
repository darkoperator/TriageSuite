// What the film shows, when and with which words. The scenes take their timing and captions from here;
// timing.test.mjs checks this file without rendering anything, so it imports nothing.

/** Seconds a caption takes to appear and to leave, inside its beat. */
export const CAPTION_IN = 0.25;
export const CAPTION_OUT = 0.2;
/** Seconds a scene takes to fade into the next, at the start of the next. */
export const TRANSITION = 0.4;

export interface Beat {
  seconds: number;
  /** The words on screen during the beat; at most 70 characters. */
  caption: string;
  /** Ids from walkthrough/screens/shots.json, in the order they appear. */
  shots?: string[];
}

export interface Scene {
  id: string;
  seconds: number;
  /** The scene in one line; it is not on screen. */
  caption: string;
  path: "both" | "standalone" | "agent";
  beats: Beat[];
}

export const SCENES: Scene[] = [
  {
    id: "title",
    seconds: 8,
    caption: "What the film is about",
    path: "both",
    beats: [
      { seconds: 3.2, caption: "From a Windows capture to a finished timeline" },
      { seconds: 4.8, caption: "The case: someone broke into a web server. How? What did they leave?" },
    ],
  },
  {
    id: "install",
    seconds: 12,
    caption: "One installer for everything",
    path: "both",
    beats: [
      { seconds: 3.5, caption: "Run setup.exe and keep the defaults", shots: ["install-welcome"] },
      { seconds: 5, caption: "It also installs Hayabusa and Takajo for the event logs", shots: ["install-details"] },
      { seconds: 3.5, caption: "Open a new terminal: the commands are on PATH" },
    ],
  },
  {
    id: "setup",
    seconds: 8,
    caption: "OxideLens knows the installed tools",
    path: "both",
    beats: [
      { seconds: 3.5, caption: "Open OxideLens and click the gear for Settings", shots: ["settings-found"] },
      { seconds: 4.5, caption: "Check that it sees TriageSuite, Hayabusa and Takajo", shots: ["settings-found"] },
    ],
  },
  {
    id: "process",
    seconds: 14,
    caption: "One run turns the capture into a case",
    path: "both",
    beats: [
      { seconds: 4.5, caption: "One command runs every parser that fits the capture" },
      { seconds: 3.3, caption: "Two tools report failures: empty registry backups" },
      { seconds: 3, caption: "Or run it inside OxideLens", shots: ["processing-tab"] },
      { seconds: 3.2, caption: "The case is ready: one host, 233,774 rows", shots: ["overview"] },
    ],
  },
  {
    id: "split",
    seconds: 6,
    caption: "Two ways to work the case",
    path: "both",
    beats: [{ seconds: 6, caption: "Two ways to work the case. Your rules decide which." }],
  },
  {
    id: "standalone",
    seconds: 34,
    caption: "The analyst works the case alone",
    path: "standalone",
    beats: [
      { seconds: 4.2, caption: "Start at Needs attention: each line opens the rows behind it", shots: ["attention"] },
      { seconds: 3.6, caption: "Hayabusa's high alerts point to scheduled tasks", shots: ["hayabusa"] },
      { seconds: 4.2, caption: "Find one address everywhere: 334 hits in 7 datasets", shots: ["find-ip"] },
      { seconds: 4.3, caption: "Stack logons, rarest first: five came from that address", shots: ["stack-rare"] },
      { seconds: 5.2, caption: "S or X marks a row; M also puts it on the timeline", shots: ["rows-marked"] },
      { seconds: 4, caption: "Give each entry a title, a tactic and a technique", shots: ["timeline-entry"] },
      { seconds: 4, caption: "Record the hosts, accounts and IOCs you confirm", shots: ["records"] },
      { seconds: 4.5, caption: "The story: a guessed password, a dropped tool, a task that stays", shots: ["timeline-standalone"] },
    ],
  },
  {
    id: "agent",
    seconds: 22,
    caption: "An agent proposes, the analyst decides",
    path: "agent",
    beats: [
      { seconds: 4.4, caption: "The other path: an agent works a case through OxideLens" },
      { seconds: 4.4, caption: "It writes findings with a time, a reason and evidence rows" },
      { seconds: 3.4, caption: "The chip counts what waits for your review", shots: ["agent-chip-working"] },
      { seconds: 4.6, caption: "In Review, read its reasoning and check the rows", shots: ["review-queue"] },
      { seconds: 5.2, caption: "You decide: A accepts, E accepts and edits, R rejects", shots: ["review-queue", "review-accept"] },
    ],
  },
  {
    id: "join",
    seconds: 16,
    caption: "Both paths end on the same sheet, ready to export",
    path: "both",
    beats: [
      { seconds: 4.5, caption: "Both paths end on the Timeline sheet; this is the agent path's", shots: ["timeline-final"] },
      { seconds: 3.5, caption: "The IOCs are listed, ready to search for elsewhere", shots: ["records-final"] },
      { seconds: 4, caption: "Export the timeline, a workbook or a report", shots: ["export"] },
      { seconds: 4, caption: "Follow the guide: docs/WALKTHROUGH.md" },
    ],
  },
];

/** The README loop: pieces of the film, `from` seconds into a scene. */
export const LOOP: { scene: string; from: number; seconds: number }[] = [
  { scene: "install", from: 4.9, seconds: 2.9 },
  { scene: "process", from: 0.5, seconds: 3.7 },
  { scene: "standalone", from: 30.4, seconds: 3.3 },
];

/** Seconds from the start of the film to the start of a scene. */
export function sceneStart(id: string): number {
  const index = SCENES.findIndex((scene) => scene.id === id);
  if (index < 0) throw new Error(`no scene ${id}`);
  return SCENES.slice(0, index).reduce((total, scene) => total + scene.seconds, 0);
}
