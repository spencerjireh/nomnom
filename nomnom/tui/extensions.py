"""The Extensions screen."""

from __future__ import annotations

import curses

from ..bundler.register import (
    KINDS,
    register_values,
)
from ..extensions import _extension_table
from .screen import (
    Screen,
    ScreenAction,
)
from .widgets import (
    _confirm_modal,
    _setup_theme,
    _text_input_field,
)


class ExtensionsScreen(Screen):
    """Editable view of the four auto-managed extension lists.

    Section cursor (h/l) selects a list; entry cursor (j/k) selects an
    item within it. `a` opens an add input, `d` deletes the focused
    entry (with confirm). Edits are applied via `cmd_register`, which
    rewrites the marker block in nomnom.py."""

    title = "Extensions"
    help_lines = [
        "h/l or ←/→   switch section",
        "j/k or ↑/↓   move within section",
        "a            add a new value",
        "d            delete the focused entry (confirms)",
        "esc / q      back to the picker",
    ]

    # (display label, register kind, value-source iterable)
    _SECTION_DEFS = (
        ("Text extensions", "text", "TEXT_EXTENSIONS"),
        ("Binary extensions", "binary", "BINARY_EXTENSIONS"),
        ("Known text names", "name", "KNOWN_TEXT_NAMES"),
        ("Secret patterns", "secret", "SECRET_PATTERNS"),
    )

    def __init__(self) -> None:
        self.step = "view"
        self.section_cursor = 0
        self.entry_cursor = 0
        self.add_buf = ""
        self.sections = self._load_sections()
        self.message = ""
        self.error = ""

    @classmethod
    def _load_sections(cls) -> list[tuple[str, str, list[str]]]:
        """Return [(label, kind, sorted entries), ...]."""
        # Read the live tables so a register/unregister shows up on reload.
        return [
            (label, kind, sorted(_extension_table(name))) for label, kind, name in cls._SECTION_DEFS
        ]

    def _current(self) -> tuple[str, str, list[str]]:
        return self.sections[self.section_cursor]

    def _capture_register(self, kind: str, value: str, *, remove: bool) -> int:
        """Apply a register/unregister via the structured `register_values` API
        and translate the outcome into self.message (info) or self.error."""
        self.message = ""
        self.error = ""
        result = register_values(kind, [value], remove=remove)
        if result.conflicts:
            _, other_kind = result.conflicts[0]
            other_name = KINDS[other_kind].target_name
            self.error = (
                f"{value!r} is already in {other_name}. unregister it from {other_kind} first."
            )
            rc = 1
        elif result.added:
            self.message = f"added {value!r} to {result.target_name}"
            rc = 0
        elif result.removed:
            self.message = f"removed {value!r} from {result.target_name}"
            rc = 0
        elif result.no_ops and remove:
            self.message = f"{value!r} not in {result.target_name} (no change)"
            rc = 0
        elif result.no_ops:
            self.message = f"{value!r} already in {result.target_name} (no change)"
            rc = 0
        else:
            self.error = "register failed"
            rc = 1
        self.sections = self._load_sections()
        _, _, entries = self._current()
        if not entries:
            self.entry_cursor = 0
        elif self.entry_cursor >= len(entries):
            self.entry_cursor = len(entries) - 1
        return rc

    def render(self, stdscr) -> None:  # pragma: no cover - curses I/O
        theme = _setup_theme()
        h, w = stdscr.getmaxyx()
        try:
            stdscr.addstr(0, 0, f" {self.title} ".ljust(max(1, w - 1)), theme["filter"])
        except curses.error:
            pass

        if self.step == "add":
            label, kind, _ = self._current()
            _text_input_field(
                stdscr, 2, 2, f"Add to {label} ({kind}):", self.add_buf, theme, max(1, w - 4)
            )
            if self.error:
                try:
                    stdscr.addstr(5, 2, f"error: {self.error}", theme["dim"])
                except curses.error:
                    pass
            footer = "enter:add  esc:cancel  ?:help"
            try:
                stdscr.addstr(h - 1, 0, footer[: max(1, w - 1)], theme["dim"])
            except curses.error:
                pass
            return

        # view step
        row = 2
        for si, (label, kind, entries) in enumerate(self.sections):
            if row >= h - 4:
                break
            is_active_section = si == self.section_cursor
            head_attr = theme["cursor"] if is_active_section else theme["dim"]
            head = f"  {label} ({kind})  [{len(entries)}]"
            try:
                stdscr.addstr(row, 0, head[: max(1, w - 1)], head_attr)
            except curses.error:
                pass
            row += 1
            if is_active_section and entries:
                # Render entries on a wrapped line, highlight focused one.
                # We render one entry per cell-row for clarity if it fits.
                ec = max(0, min(self.entry_cursor, len(entries) - 1))
                line_parts = []
                for ei, e in enumerate(entries):
                    if ei == ec:
                        line_parts.append(f"[{e}]")
                    else:
                        line_parts.append(e)
                line = "    " + "  ".join(line_parts)
            else:
                line = "    " + "  ".join(entries) if entries else "    (empty)"
            try:
                stdscr.addstr(row, 0, line[: max(1, w - 1)], 0)
            except curses.error:
                pass
            row += 2

        msg_row = h - 3
        if self.message:
            try:
                stdscr.addstr(msg_row, 0, self.message[: max(1, w - 1)], theme["dim"])
            except curses.error:
                pass
        if self.error:
            try:
                stdscr.addstr(msg_row - 1, 0, f"error: {self.error}"[: max(1, w - 1)], theme["dim"])
            except curses.error:
                pass
        try:
            stdscr.addstr(
                h - 1,
                0,
                "h/l:section  j/k:entry  a:add  d:delete  esc/q:back  ?:help"[: max(1, w - 1)],
                theme["dim"],
            )
        except curses.error:
            pass

    def handle_key(self, ch: int, stdscr=None):
        if self.step == "add":
            if ch in (ord("q"), 3, 27):
                self.step = "view"
                self.add_buf = ""
                self.error = ""
                return ScreenAction.CONTINUE
            if ch in (10, 13):
                value = self.add_buf.strip()
                if not value:
                    self.error = "empty value"
                    return ScreenAction.CONTINUE
                _, kind, _ = self._current()
                self._capture_register(kind, value, remove=False)
                if not self.error:
                    self.add_buf = ""
                    self.step = "view"
                return ScreenAction.CONTINUE
            if ch in (curses.KEY_BACKSPACE, 127, 8):
                self.add_buf = self.add_buf[:-1]
                return ScreenAction.CONTINUE
            if 32 <= ch < 127:
                self.add_buf += chr(ch)
            return ScreenAction.CONTINUE

        # view step
        if ch in (ord("q"), 3, 27):
            return ScreenAction.BACK
        if ch in (curses.KEY_RIGHT, ord("l")):
            self.section_cursor = (self.section_cursor + 1) % len(self.sections)
            self.entry_cursor = 0
            return ScreenAction.CONTINUE
        if ch in (curses.KEY_LEFT, ord("h")):
            self.section_cursor = (self.section_cursor - 1) % len(self.sections)
            self.entry_cursor = 0
            return ScreenAction.CONTINUE
        if ch in (curses.KEY_DOWN, ord("j")):
            _, _, entries = self._current()
            if entries:
                self.entry_cursor = (self.entry_cursor + 1) % len(entries)
            return ScreenAction.CONTINUE
        if ch in (curses.KEY_UP, ord("k")):
            _, _, entries = self._current()
            if entries:
                self.entry_cursor = (self.entry_cursor - 1) % len(entries)
            return ScreenAction.CONTINUE
        if ch == ord("a"):
            self.step = "add"
            self.add_buf = ""
            self.error = ""
            self.message = ""
            return ScreenAction.CONTINUE
        if ch == ord("d"):
            label, kind, entries = self._current()
            if not entries:
                self.message = "(empty section)"
                return ScreenAction.CONTINUE
            value = entries[max(0, min(self.entry_cursor, len(entries) - 1))]
            if stdscr is not None:
                ok = _confirm_modal(
                    stdscr,
                    f" delete {value!r} from {label}? ",
                    ["This rewrites the marker block in nomnom.py."],
                    default=False,
                )
                if not ok:
                    self.message = "delete cancelled."
                    return ScreenAction.CONTINUE
            self._capture_register(kind, value, remove=True)
            return ScreenAction.CONTINUE
        return ScreenAction.CONTINUE
