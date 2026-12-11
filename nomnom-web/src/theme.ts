// Light / dark. The colours live in styles/tokens.css; this only says which
// set applies, by putting data-theme on <html>. "system" removes it, and the
// CSS follows prefers-color-scheme.

import type { ThemePref } from "./types";

export function applyTheme(theme: ThemePref): void {
  if (typeof document === "undefined") return; // unit tests run without a page
  const root = document.documentElement;
  if (theme === "system") delete root.dataset.theme;
  else root.dataset.theme = theme;
}
