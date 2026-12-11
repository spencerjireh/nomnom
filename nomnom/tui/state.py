"""Whether the curses TUI currently owns the terminal."""

from __future__ import annotations

_TUI_ACTIVE = False


def _in_tui() -> bool:
    """True while the curses TUI (the picker loop or a Screen) owns the terminal.

    Helpers that would otherwise call `input()` or write raw stderr can
    branch on this to avoid corrupting the curses display.
    """
    return _TUI_ACTIVE


def _set_tui_active(active: bool) -> None:
    global _TUI_ACTIVE
    _TUI_ACTIVE = active
