"""Modals that ask which PR, issue or other item to bundle."""

from __future__ import annotations

import curses
from pathlib import Path

from ..bundler.items import (
    ITEM_KINDS,
    _classify_item_id,
    _probe_numeric_id,
    _resolve_owner_repo,
)
from ..errors import (
    NomnomError,
)
from .widgets import (
    _draw_overlay,
)


def _prompt_item_id(
    stdscr,
    root: Path,
) -> tuple[str, str] | None:  # pragma: no cover - curses I/O
    """Centered overlay collecting an item id; auto-detect the kind.

    Returns (kind, ident) on Enter, None on Esc. Hex strings route to
    `commit`, non-numeric strings to `release`, pure numbers run a
    parallel /issues/{n} + /actions/runs/{n} probe to disambiguate
    pr / issue / run (shown as a picker on multiple matches).
    """
    buf = ""
    status = ""
    try:
        stdscr.timeout(-1)
    except curses.error:
        pass
    while True:
        title = " item id ".center(50, "─")
        prompt = f"  > {buf}_"
        body = [
            title,
            "",
            prompt,
            "",
            "  number / sha / tag — nomnom infers the kind",
            "  or `<kind> <id>` (e.g. `discussion 7`, `job 42`)",
        ]
        if status:
            body.append(f"  {status}")
        body.extend(
            [
                "",
                "─" * 50,
                "  enter: confirm   esc: cancel",
            ]
        )
        _draw_overlay(stdscr, body)
        ch = stdscr.getch()
        if ch == -1:
            continue
        if ch in (27, 3):
            return None
        if ch in (10, 13):
            value = buf.strip()
            if not value:
                continue
            parts = value.split(maxsplit=1)
            if len(parts) == 2 and parts[0] in ITEM_KINDS:
                return (parts[0], parts[1])
            inferred = _classify_item_id(value)
            if inferred == "commit":
                return ("commit", value)
            if inferred == "release":
                return ("release", value)
            try:
                n = int(value)
            except ValueError:
                status = "invalid id"
                continue
            if n <= 0:
                status = "id must be positive"
                continue
            try:
                owner, name = _resolve_owner_repo(root)
            except NomnomError as e:
                status = str(e)
                continue
            status = "checking github…"
            _draw_overlay(
                stdscr,
                [
                    title,
                    "",
                    prompt,
                    "",
                    f"  {status}",
                    "",
                    "─" * 50,
                    "  enter: confirm   esc: cancel",
                ],
            )
            matches = _probe_numeric_id(root, owner, name, n)
            if not matches:
                status = f"no pr/issue/run found for #{n}"
                continue
            if len(matches) == 1:
                return (matches[0][0], value)
            chosen = _pick_item_kind(stdscr, n, matches)
            if chosen is None:
                status = ""
                continue
            return (chosen, value)
        if ch in (curses.KEY_BACKSPACE, 127, 8):
            buf = buf[:-1]
            status = ""
            continue
        if 32 <= ch < 127:
            buf += chr(ch)
            status = ""


def _pick_item_kind(
    stdscr,
    n: int,
    matches: list[tuple[str, str]],
) -> str | None:  # pragma: no cover - curses I/O
    """Show a picker for ambiguous numeric ids; return chosen kind or None."""
    try:
        stdscr.timeout(-1)
    except curses.error:
        pass
    sel = 0
    while True:
        title = " disambiguate ".center(60, "─")
        rows = [title, ""]
        for i, (kind, label) in enumerate(matches):
            mark = ">" if i == sel else " "
            row = f"  {mark} {i + 1}. {kind} #{n}: {label}"
            rows.append(row[:60])
        rows.extend(
            [
                "",
                "─" * 60,
                "  1-9 / ↑↓ select   enter: confirm   esc: cancel",
            ]
        )
        _draw_overlay(stdscr, rows, min_w=60)
        ch = stdscr.getch()
        if ch == -1:
            continue
        if ch in (27, 3):
            return None
        if ch in (10, 13):
            return matches[sel][0]
        if ord("1") <= ch <= ord("9"):
            idx = ch - ord("1")
            if idx < len(matches):
                return matches[idx][0]
        if ch in (curses.KEY_UP, ord("k")):
            sel = (sel - 1) % len(matches)
        elif ch in (curses.KEY_DOWN, ord("j")):
            sel = (sel + 1) % len(matches)
