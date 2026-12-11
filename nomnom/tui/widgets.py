"""Shared curses widgets: wrapping, text input, modals."""

from __future__ import annotations

import curses
import os

# ---------- picker ----------


def _setup_theme() -> dict[str, int]:
    """Build a curses-attribute theme dict, respecting NO_COLOR."""
    plain = {
        "dir": 0,
        "file": 0,
        "checked": curses.A_BOLD,
        "dim": curses.A_DIM,
        "filter": curses.A_BOLD,
        "cursor": curses.A_REVERSE,
    }
    if os.environ.get("NO_COLOR") is not None:
        return plain
    try:
        if not curses.has_colors():
            return plain
        curses.start_color()
    except curses.error:
        return plain
    try:
        curses.use_default_colors()
        bg = -1
    except curses.error:
        bg = curses.COLOR_BLACK
    try:
        curses.init_pair(1, curses.COLOR_CYAN, bg)
        curses.init_pair(2, curses.COLOR_GREEN, bg)
        curses.init_pair(3, curses.COLOR_YELLOW, bg)
    except curses.error:
        return plain
    return {
        "dir": curses.color_pair(1),
        "file": 0,
        "checked": curses.color_pair(2) | curses.A_BOLD,
        "dim": curses.A_DIM,
        "filter": curses.color_pair(3) | curses.A_BOLD,
        "cursor": curses.A_REVERSE,
    }


def _apply_filter_key(ch: int, filter_active: bool, filter_buf: str) -> tuple[bool, str]:
    """Update (filter_active, filter_buf) for a key pressed while filter input is open."""
    if ch in (10, 13):
        return False, filter_buf
    if ch == 27:
        return False, ""
    if ch in (curses.KEY_BACKSPACE, 127, 8):
        return filter_active, filter_buf[:-1]
    if 32 <= ch < 127:
        return filter_active, filter_buf + chr(ch)
    return filter_active, filter_buf


def _clip(s: str, width: int) -> str:
    if width <= 0:
        return ""
    if len(s) <= width:
        return s
    if width <= 1:
        return s[:width]
    return s[: width - 1] + "…"


def _utf8_key(pending: bytes, ch: int) -> tuple[bytes, str]:
    """Feed one byte-sized getch() value into a UTF-8 decoder.

    curses hands over a non-ASCII character one byte at a time. Returns
    (bytes still waiting for the rest of their character, text completed by
    this byte). Bytes that cannot be part of UTF-8 are dropped."""
    data = pending + bytes([ch])
    try:
        return b"", data.decode("utf-8")
    except UnicodeDecodeError as e:
        # "unexpected end of data" at the tail means: wait for more bytes.
        if e.end == len(data) and len(data) < 4 and e.reason == "unexpected end of data":
            return data, ""
        return b"", ""


def _wrap(text: str, width: int) -> list[str]:
    """Simple word-wrap; preserves paragraph order, drops nothing."""
    if width <= 0:
        return [text]
    out: list[str] = []
    for para in text.split("\n"):
        line = ""
        for word in para.split():
            cand = (line + " " + word).strip()
            if len(cand) <= width:
                line = cand
            else:
                if line:
                    out.append(line)
                line = word
        out.append(line)
    return out


class TextBuffer:
    """Text being typed, with a cursor: what every input on a TUI screen uses.

    `key` applies one `getch()` value and says whether it used it, so a screen
    can offer its own keys (publish, cancel) for the rest. Editing keys:
    arrows, home / end (ctrl-a for home), backspace, delete, ctrl-w (word
    back), ctrl-u (to line start), ctrl-k (to line end). In a multiline
    buffer, enter adds a line and up / down move between lines."""

    def __init__(self, text: str = "", *, multiline: bool = False) -> None:
        self.text = text
        self.pos = len(text)
        self.multiline = multiline
        self._pending = b""

    def set(self, text: str) -> None:
        self.text, self.pos, self._pending = text, len(text), b""

    def insert(self, text: str) -> None:
        self.text = self.text[: self.pos] + text + self.text[self.pos :]
        self.pos += len(text)

    def _line_start(self, pos: int | None = None) -> int:
        return self.text.rfind("\n", 0, self.pos if pos is None else pos) + 1

    def _line_end(self, pos: int | None = None) -> int:
        end = self.text.find("\n", self.pos if pos is None else pos)
        return len(self.text) if end < 0 else end

    def _delete(self, start: int, end: int) -> None:
        self.text = self.text[:start] + self.text[end:]
        self.pos = start

    def _vertical(self, down: bool) -> None:
        col = self.pos - self._line_start()
        if down:
            end = self._line_end()
            if end == len(self.text):
                self.pos = end
                return
            start = end + 1
        else:
            here = self._line_start()
            if here == 0:
                self.pos = 0
                return
            start = self._line_start(here - 1)
        self.pos = min(start + col, self._line_end(start))

    def key(self, ch: int) -> bool:
        if ch in (curses.KEY_BACKSPACE, 127, 8):
            if self.pos:
                self._delete(self.pos - 1, self.pos)
        elif ch == curses.KEY_DC:
            if self.pos < len(self.text):
                self._delete(self.pos, self.pos + 1)
        elif ch in (curses.KEY_LEFT, 2):
            self.pos = max(0, self.pos - 1)
        elif ch in (curses.KEY_RIGHT, 6):
            self.pos = min(len(self.text), self.pos + 1)
        elif ch in (curses.KEY_HOME, 1):
            self.pos = self._line_start()
        elif ch == curses.KEY_END:
            self.pos = self._line_end()
        elif ch == 11:  # ctrl-k
            self._delete(self.pos, self._line_end())
        elif ch == 21:  # ctrl-u
            self._delete(self._line_start(), self.pos)
        elif ch == 23:  # ctrl-w
            start = self.pos
            while start > 0 and self.text[start - 1].isspace():
                start -= 1
            while start > 0 and not self.text[start - 1].isspace():
                start -= 1
            self._delete(start, self.pos)
        elif self.multiline and ch in (10, 13):
            self.insert("\n")
        elif self.multiline and ch == 9:
            self.insert("  ")
        elif self.multiline and ch == curses.KEY_UP:
            self._vertical(False)
        elif self.multiline and ch == curses.KEY_DOWN:
            self._vertical(True)
        elif 32 <= ch < 127:
            self.insert(chr(ch))
        elif 128 <= ch < 256:
            self._pending, text = _utf8_key(self._pending, ch)
            if text:
                self.insert(text)
        else:
            return False
        return True

    def layout(self, width: int) -> tuple[list[str], int, int]:
        """The text broken into rows of at most `width` characters, and the
        cursor's (row, column) among them. Long lines break at the column, not
        at a word, so the cursor always maps to exactly one cell."""
        width = max(1, width)
        rows: list[str] = []
        cur = (0, 0)
        offset = 0
        for line in self.text.split("\n"):
            chunks = [line[i : i + width] for i in range(0, len(line), width)] or [""]
            if line and len(line) % width == 0:
                chunks.append("")  # room for a cursor after a full row
            for n, chunk in enumerate(chunks):
                start = offset + n * width
                last = n == len(chunks) - 1
                if start <= self.pos <= start + len(chunk) and (last or self.pos < start + width):
                    cur = (len(rows), self.pos - start)
                rows.append(chunk)
            offset += len(line) + 1
        return rows, cur[0], cur[1]


def _fit_footer(parts: list[str], width: int, sep: str = "  ") -> str:
    """As many key hints as fit in `width`, in order. Put the ones that matter
    most first; the rest are in the `?` help."""
    out = ""
    for part in parts:
        cand = part if not out else out + sep + part
        if len(cand) > width:
            break
        out = cand
    return out


def _text_input_field(
    stdscr,
    y: int,
    x: int,
    label: str,
    buf: str,
    theme,
    width: int,
    *,
    active: bool = False,
    read_only: bool = False,
) -> None:  # pragma: no cover - curses I/O
    """Render `label` on row `y` and the value on row `y+1` at column `x`.

    Used by every screen that takes a free-text field (path, PR number,
    extension value). The caller owns the input state; this helper only
    draws. Clips long buffers to `width` (use the screen's available
    columns).

    `active=True` highlights the label so the focused row stands out.
    `read_only=True` drops the leading `> ` prompt — use for status/toggle
    rows (destination, diff toggle) that the user interacts with via a
    dedicated key, not by typing."""
    try:
        label_attr = theme["cursor"] if active else theme["dim"]
        stdscr.addstr(y, x, label, label_attr)
        line = buf if read_only else "> " + buf
        stdscr.addstr(y + 1, x, line[:width], 0)
    except curses.error:
        pass


def _confirm_modal(
    stdscr,
    title: str,
    lines: list[str],
    default: bool = False,
) -> bool:  # pragma: no cover - curses I/O
    """Centered modal with a y/N (or Y/n) gate. Blocks on getch.

    Returns True for `y`/`Y`, False for `n`/`N`/Esc, and `default` on
    Enter. Useful for destructive confirmations from inside a Screen."""
    prompt = " [Y/n] " if default else " [y/N] "
    body = [title.center(50, "─"), *lines, "─" * 50, prompt]
    _draw_overlay(stdscr, body)
    return _modal_yn(stdscr, default=default)


def _draw_overlay(
    stdscr,
    body: list[str],
    min_w: int = 50,
) -> None:  # pragma: no cover - curses I/O
    h, w = stdscr.getmaxyx()
    box_w = min(max(1, w - 2), max(max(len(r) for r in body) + 4, min_w))
    box_h = min(max(1, h - 2), len(body) + 2)
    y0 = max(0, (h - box_h) // 2)
    x0 = max(0, (w - box_w) // 2)
    for i in range(box_h):
        try:
            stdscr.addstr(y0 + i, x0, " " * box_w, curses.A_REVERSE)
        except curses.error:
            pass
    for i, line in enumerate(body[: box_h - 1]):
        try:
            stdscr.addstr(
                y0 + 1 + i,
                x0 + 2,
                line[: max(0, box_w - 4)],
                curses.A_REVERSE,
            )
        except curses.error:
            pass
    stdscr.refresh()


def _modal_wait_key(stdscr) -> int:  # pragma: no cover - curses I/O
    """Block (forcing timeout(-1)) until a real keypress and return it.

    The caller may have set a non-blocking timeout for a progress poll; force
    blocking so a modal doesn't dismiss itself before it can be read."""
    try:
        stdscr.timeout(-1)
    except curses.error:
        pass
    while True:
        ch = stdscr.getch()
        if ch != -1:
            return ch


def _modal_yn(stdscr, default: bool) -> bool:  # pragma: no cover - curses I/O
    """Block on a y/N gate: y/Y->True, n/N/q/Esc/Ctrl-C->False, Enter->default."""
    try:
        stdscr.timeout(-1)
    except curses.error:
        pass
    while True:
        ch = stdscr.getch()
        if ch in (ord("y"), ord("Y")):
            return True
        if ch in (ord("n"), ord("N"), ord("q"), 27, 3):
            return False
        if ch in (10, 13):
            return default
