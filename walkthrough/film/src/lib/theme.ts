// OxideLens's own dark colours, read from its stylesheet so that the film cannot drift from the app.
import tokens from "@repo/oxidelens/app/src/theme/tokens.css?raw";

const dark = /:root\[data-theme="dark"\] \{([\s\S]*?)\n\}/.exec(tokens)?.[1];
if (!dark) throw new Error("tokens.css has no dark theme");

/** The value of a colour variable of OxideLens, such as `--accent`. */
export function token(name: `--${string}`): string {
  const value = new RegExp(`^\\s*${name}:\\s*([^;]+);`, "m").exec(dark!)?.[1];
  if (!value) throw new Error(`tokens.css has no ${name}`);
  return value;
}

export const UI_FONT = "Film Inter";
export const MONO_FONT = "Film Mono";

/** The area above the caption that holds each scene's picture. */
export const STAGE = { x: 0, y: -60, width: 1840, height: 900 };
