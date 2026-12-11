"""The Screen base class every TUI screen implements."""

from __future__ import annotations

import enum

# ---------- TUI app shell ----------


class ScreenAction(enum.Enum):
    CONTINUE = "continue"
    BACK = "back"
    QUIT = "quit"


class Screen:
    """Base class for TUI screens. Subclasses override render/handle_key.

    Returning another Screen instance from handle_key pushes it onto the
    stack. ScreenAction.BACK pops, ScreenAction.QUIT exits the app,
    ScreenAction.CONTINUE redraws."""

    title: str = "nomnom"
    help_lines: list[str] = []

    def render(self, stdscr) -> None:  # pragma: no cover - curses I/O
        raise NotImplementedError

    def handle_key(self, ch: int, stdscr=None) -> ScreenAction | Screen:  # pragma: no cover
        raise NotImplementedError

    def on_idle(self, stdscr) -> ScreenAction | Screen:  # pragma: no cover
        """Called when getch() times out (the screen set a non-blocking
        timeout). Screens that poll (e.g. the receiver) do their work here;
        the default is a no-op redraw."""
        return ScreenAction.CONTINUE
