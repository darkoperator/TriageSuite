import { isCmdError } from "../api";

/** The text to show for a rejected command: the backend's own message when it is one of its refusals. */
export const messageOf = (e: unknown) => (isCmdError(e) ? e.message : e instanceof Error ? e.message : String(e));
