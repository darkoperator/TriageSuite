// The TriageSuite a window screen works with: the saved path, or with none saved the one installed on this machine
// (the backend applies the same rule to what it runs). A saved path is never replaced here, even one that is gone.
import { useEffect, useState } from "react";
import { processingFoundBinary } from "../api";
import type { FoundBinary } from "../contract/generated/FoundBinary";
import { messageOf } from "../settings/messageOf";

/** The backend's answer: what it found (`null`: nothing), or why it could not look. */
type Lookup = { found: FoundBinary | null; error: null } | { found: null; error: string };

/** `saved` is the settings' path. The installed one is looked for when the screen mounts, and again on `retry`. */
export function useEffectiveBinary(saved: string | null): {
  binary: string | null;
  found: FoundBinary | null;
  saved: string | null;
  /** Nothing is saved and the lookup, which runs the suite and can take seconds, has not answered yet. */
  looking: boolean;
  /** Why the last lookup failed, which is not the same as finding nothing. */
  error: string | null;
  retry(): void;
} {
  // `null` until the backend answers.
  const [lookup, setLookup] = useState<Lookup | null>(null);
  const [attempt, setAttempt] = useState(0);
  useEffect(() => {
    let live = true;
    processingFoundBinary().then(
      (found) => live && setLookup({ found, error: null }),
      (e: unknown) => live && setLookup({ found: null, error: messageOf(e) }),
    );
    return () => {
      live = false;
    };
  }, [attempt]);
  const found = lookup?.found ?? null;
  const problem = lookup?.error ?? null;
  return {
    binary: saved ?? found?.path ?? null,
    found,
    saved,
    looking: saved === null && lookup === null,
    error: problem === null ? null : `Could not look for an installed TriageSuite: ${problem}`,
    retry: () => {
      setLookup(null);
      setAttempt((n) => n + 1);
    },
  };
}
