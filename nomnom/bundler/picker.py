"""The curses file picker."""

from __future__ import annotations

import curses
import enum
from pathlib import Path
from typing import NamedTuple, TypeVar

from ..posting import (
    _has_send_target,
)
from ..tui.item_prompt import (
    _prompt_item_id,
)
from ..tui.widgets import (
    _apply_filter_key,
    _clip,
    _setup_theme,
)
from .scan import (
    _fmt_loc,
    _fmt_size,
    _fmt_tokens,
    is_binary,
)
from .tree import (
    Node,
    cascade_check,
    visible_indices,
)
from .types import (
    Destination,
)

_E = TypeVar("_E", bound=enum.IntEnum)


def _cycle(value: _E, members: type[_E], allowed: tuple[_E, ...] | None) -> _E:
    """Advance `value` to the next member, restricted to `allowed` if given.

    If `value` isn't in `allowed`, snap to the first allowed entry."""
    if allowed is None:
        return members((int(value) + 1) % len(members))
    if value not in allowed:
        return allowed[0]
    return allowed[(allowed.index(value) + 1) % len(allowed)]


def cycle_destination(
    d: Destination,
    allowed: tuple[Destination, ...] | None = None,
) -> Destination:
    """Advance `d` to the next destination.

    `allowed` restricts the cycle to a subset (used inside the TUI to hide
    STDOUT, which is meaningless when curses owns the terminal)."""
    return _cycle(d, Destination, allowed)


class Verb(enum.IntEnum):
    BUNDLE = 0
    COMMIT = 1
    PR = 2
    ITEM = 3


def cycle_verb(v: Verb, allowed: tuple[Verb, ...] | None = None) -> Verb:
    """Advance `v` to the next verb, restricted to `allowed` if given.

    Non-git directories pass `allowed=(Verb.BUNDLE,)` so cycling is a no-op."""
    return _cycle(v, Verb, allowed)


def compute_summary(nodes: list[Node]) -> tuple[int, int, int]:
    """(file_count, total_bytes, approx_tokens) over checked non-dir nodes."""
    count = 0
    total_bytes = 0
    total_tokens = 0
    for n in nodes:
        if n.is_dir or not n.checked:
            continue
        count += 1
        total_bytes += n.size
        total_tokens += n.tokens
    return count, total_bytes, total_tokens


def format_footer(
    dest: Destination,
    include_tree: bool,
    summary: tuple[int, int, int],
    width: int,
    verb: Verb = Verb.BUNDLE,
) -> str:
    """Render the picker's summary/toggle row, truncated to width.

    Layout: `selected: N files | <size> ~<tok>   verb: V  dest: X  tree: on|off`.
    On narrow widths, drop the size/token block first, then the verb/dest/tree
    block; the selected-count is the last to go."""
    files, total_bytes, approx_tokens = summary
    left = f"selected: {files} files"
    stats = f" | {_fmt_size(total_bytes)} {_fmt_tokens(approx_tokens)}"
    right = (
        f"verb: {verb.name.lower()}  "
        f"dest: {dest.name.lower()}  "
        f"tree: {'on' if include_tree else 'off'}"
    )
    full_left = left + stats
    gap = "  "
    if len(full_left) + len(gap) + len(right) <= width:
        pad = width - len(full_left) - len(right)
        return full_left + " " * pad + right
    if len(left) + len(gap) + len(right) <= width:
        pad = width - len(left) - len(right)
        return left + " " * pad + right
    if len(full_left) <= width:
        return full_left
    return left[:width]


class PickResult(NamedTuple):
    selected: set[str]
    destination: Destination
    include_tree: bool
    verb: Verb = Verb.BUNDLE
    item_kind: str | None = None
    item_id: str | None = None


# Sentinel returned by `_picker_ui` (only when `allow_more=True`) to signal the
# user pressed `m` for the "more" overlay. Keeps the return contract as
# None=cancel/quit, PickResult=emit, PICKER_MORE=excursion — without perturbing
# PickResult's value-compared shape.
PICKER_MORE = object()


PREVIEW_MAX_BYTES = 2_000_000
PREVIEW_MIN_TERMINAL_WIDTH = 100


def render_preview(
    path: Path | None,
    max_lines: int,
    max_cols: int,
) -> list[str]:
    """Pure helper: return up to max_lines preview lines for `path`.

    - Binary / too-large / unreadable files return a one-line stats label.
    - Text files return their first chunk, decoded with errors="replace"
      and clipped to max_cols per line.
    - Lines are not padded; the caller handles column alignment."""
    if path is None or max_lines <= 0 or max_cols <= 0:
        return []
    try:
        size = path.stat().st_size
    except OSError:
        return [_clip("(unreadable)", max_cols)]
    if is_binary(path):
        return [_clip(f"(binary, {_fmt_size(size)})", max_cols)]
    if size > PREVIEW_MAX_BYTES:
        return [_clip(f"(too large to preview, {_fmt_size(size)})", max_cols)]
    try:
        with open(path, "rb") as f:
            raw = f.read(min(8192, max_lines * max_cols * 2))
    except OSError:
        return [_clip("(unreadable)", max_cols)]
    text = raw.decode("utf-8", errors="replace")
    if not text:
        return [_clip("(empty)", max_cols)]
    lines = text.splitlines() or [""]
    return [_clip(line, max_cols) for line in lines[:max_lines]]


def _picker_ui(
    stdscr,
    nodes: list[Node],
    root: Path | None = None,
    initial_destination: Destination = Destination.FILE,
    initial_include_tree: bool = True,
    allow_stdout: bool = True,
    allow_git_verbs: bool = False,
    allow_more: bool = False,
    banner: str | None = None,
    initial_verb: Verb = Verb.BUNDLE,
):
    """Run the picker loop on an existing `stdscr`.

    Returns a `PickResult` (Enter), `None` (q / cancel), or the `PICKER_MORE`
    sentinel (only when `allow_more=True` and the user pressed `m`).

    `pick()` calls this through `curses.wrapper`. The interactive picker loop
    (`_run_picker_loop`) calls it directly, since `curses.wrapper` cannot nest.
    `allow_stdout=False` drops STDOUT from the `d` cycle — meaningless when
    curses owns the terminal. `allow_git_verbs=True` enables the `v` verb cycle
    through Commit/PR/Item in addition to the default Bundle; non-git
    directories should leave it False so the cycle collapses to Bundle.
    `allow_more=True` enables the `m` key (returns `PICKER_MORE`). `banner` is a
    transient one-line status (e.g. "bundled → …") drawn above the footer.
    `initial_verb` seeds the `v` cycle so the loop can carry the verb forward
    (snapped back to Bundle when git verbs are unavailable)."""
    if not nodes:
        dest = initial_destination
        if not allow_stdout and dest == Destination.STDOUT:
            dest = Destination.FILE
        return PickResult(set(), dest, initial_include_tree)

    # STDOUT only when a TTY-free pipe is allowed (CLI); SEND only when a
    # default feed exists to broadcast to.
    base = [Destination.FILE, Destination.CLIPBOARD]
    if allow_stdout:
        base.append(Destination.STDOUT)
    if _has_send_target():
        base.append(Destination.SEND)
    cycle_allowed: tuple[Destination, ...] = tuple(base)
    if initial_destination not in cycle_allowed:
        initial_destination = Destination.FILE

    verb_allowed: tuple[Verb, ...] = (
        (Verb.BUNDLE, Verb.COMMIT, Verb.PR, Verb.ITEM) if allow_git_verbs else (Verb.BUNDLE,)
    )

    cancelled = False
    destination = initial_destination
    include_tree = initial_include_tree
    # Snap a carried-over verb back to Bundle when git verbs aren't available
    # (e.g. re-entering the picker in a non-git dir).
    verb = initial_verb if initial_verb in verb_allowed else Verb.BUNDLE
    item_kind: str | None = None
    item_id: str | None = None
    preview_visible = root is not None

    curses.curs_set(0)
    stdscr.keypad(True)
    # Force blocking getch. A prior "more" excursion (e.g. ReceiveScreen) may
    # have left a non-blocking timeout set; without this the re-entered picker
    # would spin at 100% CPU. No-op on the one-shot `pick()` path.
    stdscr.timeout(-1)
    try:
        curses.mousemask(curses.BUTTON1_CLICKED | curses.BUTTON1_DOUBLE_CLICKED)
    except curses.error:
        pass
    theme = _setup_theme()
    cursor_ni: int = 0
    viewport = 0
    filter_active = False
    filter_buf = ""
    sort_mode = "alpha"
    preview_cache: dict[tuple[int, int, int], list[str]] = {}

    def _sort_key(n: Node):
        return (-n.size, n.name)

    while True:
        sk = _sort_key if sort_mode == "size" else None
        if filter_buf:
            q = filter_buf.lower()
            matches = [i for i, n in enumerate(nodes) if q in n.rel.lower()]
            if sk is not None:
                matches.sort(key=lambda i: sk(nodes[i]))
            visible = matches
        else:
            visible = visible_indices(nodes, sort_key=sk)

        h, w = stdscr.getmaxyx()
        list_h = max(1, h - 3)
        if visible:
            if cursor_ni not in visible:
                cursor_ni = visible[0]
            cursor_pos = visible.index(cursor_ni)
            if cursor_pos < viewport:
                viewport = cursor_pos
            elif cursor_pos >= viewport + list_h:
                viewport = cursor_pos - list_h + 1
        else:
            cursor_pos = 0
            viewport = 0

        show_preview = preview_visible and root is not None and w >= PREVIEW_MIN_TERMINAL_WIDTH
        if show_preview:
            tree_w = max(40, int(w * 0.6))
            preview_x = tree_w + 1
            preview_w = max(0, w - preview_x)
        else:
            tree_w = w
            preview_x = preview_w = 0

        stdscr.erase()
        if not visible:
            try:
                stdscr.addstr(0, 0, "(no matches)", theme["dim"])
            except curses.error:
                pass
        for row in range(list_h):
            vi = viewport + row
            if vi >= len(visible):
                break
            ni = visible[vi]
            n = nodes[ni]
            check = "[x]" if n.checked else "[ ]"
            indent = "" if filter_buf else "  " * n.depth
            if n.is_dir:
                glyph = "v " if n.expanded else "> "
            else:
                glyph = "  "
            label = n.rel if filter_buf else n.name
            if n.is_dir and not label.endswith("/"):
                label += "/"
            prefix = f"{check} {indent}{glyph}{label}"
            if n.read_error:
                stat_variants = ("?  ?  ?", "?  ?", "?")
            else:
                s_size = _fmt_size(n.size)
                s_loc = _fmt_loc(n.loc)
                s_tok = _fmt_tokens(n.tokens)
                stat_variants = (
                    f"{s_size}  {s_loc}  {s_tok}",
                    f"{s_size}  {s_loc}",
                    s_size,
                )
            chosen_suffix = ""
            gap = 2
            avail = tree_w - 1
            for cand in stat_variants:
                if len(prefix) + gap + len(cand) <= avail:
                    chosen_suffix = cand
                    break
            if chosen_suffix:
                pad_len = avail - len(prefix) - len(chosen_suffix)
                main = prefix + " " * pad_len
            else:
                main = prefix[:avail]
            if verb != Verb.BUNDLE:
                attr = theme["dim"]
            elif n.checked:
                attr = theme["checked"]
            elif n.is_dir:
                attr = theme["dir"]
            else:
                attr = theme["file"]
            suffix_attr = theme["dim"]
            if vi == cursor_pos:
                attr |= theme["cursor"]
                suffix_attr |= theme["cursor"]
            try:
                stdscr.addstr(row, 0, main, attr)
                if chosen_suffix:
                    stdscr.addstr(row, len(main), chosen_suffix, suffix_attr)
            except curses.error:
                pass

        if show_preview and preview_w > 0:
            cur_node = nodes[cursor_ni]
            preview_lines: list[str]
            if cur_node.is_dir or root is None:
                preview_lines = []
            else:
                cache_key = (cursor_ni, list_h, preview_w)
                cached = preview_cache.get(cache_key)
                if cached is None:
                    cached = render_preview(
                        root / cur_node.rel,
                        list_h,
                        preview_w,
                    )
                    preview_cache[cache_key] = cached
                preview_lines = cached
            for row, line in enumerate(preview_lines[:list_h]):
                try:
                    stdscr.addstr(row, preview_x, line, theme["dim"])
                except curses.error:
                    pass

        summary = compute_summary(nodes)
        if h >= 3:
            footer = format_footer(
                destination,
                include_tree,
                summary,
                max(1, w - 1),
                verb,
            )
            try:
                stdscr.addstr(h - 3, 0, footer, theme["dim"])
            except curses.error:
                pass
        if filter_active or filter_buf:
            try:
                stdscr.addstr(h - 2, 0, "/ ", theme["filter"])
                stdscr.addstr(filter_buf[: max(0, w - 3)], theme["filter"])
            except curses.error:
                pass
        elif banner:
            # Transient "last action" notice; shares row h-2 with the filter
            # input, so only drawn when the filter is inactive and empty.
            try:
                stdscr.addstr(h - 2, 0, banner[: max(1, w - 1)], theme["filter"])
            except curses.error:
                pass
        more_hint = "  m:more" if allow_more else ""
        if len(verb_allowed) > 1:
            status = (
                "space:toggle  /:filter  v:verb  d:dest  t:tree  p:preview  "
                "s:sort  a:toggle-visible  enter:run" + more_hint + "  q:quit"
            )
        else:
            status = (
                "space:toggle  /:filter  d:dest  t:tree  p:preview  "
                "s:sort  a:toggle-visible  enter:write" + more_hint + "  q:quit"
            )
        try:
            stdscr.addstr(h - 1, 0, status[: w - 1], theme["dim"])
        except curses.error:
            pass
        stdscr.refresh()

        ch = stdscr.getch()

        if ch == curses.KEY_RESIZE:
            continue

        if filter_active:
            filter_active, filter_buf = _apply_filter_key(ch, filter_active, filter_buf)
            continue

        if ch == curses.KEY_MOUSE:
            try:
                _, _mx, my, _mz, bstate = curses.getmouse()
            except curses.error:
                continue
            if 0 <= my < list_h:
                new_pos = viewport + my
                if 0 <= new_pos < len(visible):
                    cursor_pos = new_pos
                    cursor_ni = visible[cursor_pos]
                    n = nodes[cursor_ni]
                    if bstate & curses.BUTTON1_DOUBLE_CLICKED and n.is_dir:
                        n.expanded = not n.expanded
                    elif verb == Verb.BUNDLE:
                        cascade_check(nodes, cursor_ni, not n.checked)
            continue

        if visible and ch in (curses.KEY_DOWN, ord("j")):
            cursor_pos = min(cursor_pos + 1, len(visible) - 1)
            cursor_ni = visible[cursor_pos]
        elif visible and ch in (curses.KEY_UP, ord("k")):
            cursor_pos = max(cursor_pos - 1, 0)
            cursor_ni = visible[cursor_pos]
        elif visible and ch == curses.KEY_NPAGE:
            cursor_pos = min(cursor_pos + list_h, len(visible) - 1)
            cursor_ni = visible[cursor_pos]
        elif visible and ch == curses.KEY_PPAGE:
            cursor_pos = max(cursor_pos - list_h, 0)
            cursor_ni = visible[cursor_pos]
        elif visible and ch in (curses.KEY_HOME, ord("g")):
            cursor_pos = 0
            cursor_ni = visible[0]
        elif visible and ch in (curses.KEY_END, ord("G")):
            cursor_pos = len(visible) - 1
            cursor_ni = visible[cursor_pos]
        elif visible and ch == ord(" ") and verb == Verb.BUNDLE:
            cascade_check(nodes, cursor_ni, not nodes[cursor_ni].checked)
        elif visible and ch in (curses.KEY_RIGHT, ord("l")):
            if nodes[cursor_ni].is_dir:
                nodes[cursor_ni].expanded = True
        elif visible and ch in (curses.KEY_LEFT, ord("h")):
            n = nodes[cursor_ni]
            if n.is_dir and n.expanded:
                n.expanded = False
            elif n.parent is not None:
                cursor_ni = n.parent
        elif ch == ord("E"):
            for nn in nodes:
                if nn.is_dir:
                    nn.expanded = True
        elif ch == ord("C"):
            for nn in nodes:
                if nn.is_dir:
                    nn.expanded = False
        elif ch == ord("/"):
            filter_active = True
        elif ch == 27:
            filter_buf = ""
        elif ch == ord("a") and verb == Verb.BUNDLE:
            any_unchecked = any(not nodes[v].checked for v in visible)
            for v in visible:
                cascade_check(nodes, v, any_unchecked)
        elif ch == ord("s"):
            sort_mode = "size" if sort_mode == "alpha" else "alpha"
        elif ch == ord("d"):
            destination = cycle_destination(destination, cycle_allowed)
        elif ch == ord("t"):
            include_tree = not include_tree
        elif ch == ord("p"):
            preview_visible = not preview_visible
        elif ch == ord("v"):
            verb = cycle_verb(verb, verb_allowed)
        elif ch == ord("m") and allow_more:
            return PICKER_MORE
        elif ch in (10, 13):
            if verb == Verb.ITEM:
                if root is None:
                    continue
                picked = _prompt_item_id(stdscr, root)
                if picked is None:
                    continue
                item_kind, item_id = picked
            break
        elif ch in (ord("q"), 3):
            cancelled = True
            break

    if cancelled:
        return None
    if verb == Verb.BUNDLE:
        selected = {n.rel for n in nodes if n.checked and not n.is_dir}
    else:
        selected = set()
    return PickResult(
        selected=selected,
        destination=destination,
        include_tree=include_tree,
        verb=verb,
        item_kind=item_kind,
        item_id=item_id,
    )


def pick(
    nodes: list[Node],
    root: Path | None = None,
    initial_destination: Destination = Destination.FILE,
    initial_include_tree: bool = True,
    allow_git_verbs: bool = False,
) -> PickResult | None:
    """CLI entry: run `_picker_ui` under its own `curses.wrapper`.

    The interactive picker loop (`_run_picker_loop`) calls `_picker_ui`
    directly instead (curses.wrapper can't nest).
    `allow_git_verbs=True` enables the `v` verb cycle through Commit/PR/Item
    in the footer; callers should pass True only when `root` is a git repo.
    """
    if not nodes:
        return PickResult(set(), initial_destination, initial_include_tree)
    # curses.wrapper passes *args/**kwds through and returns the callable's
    # value (and restores the terminal on exception), so no accumulator needed.
    try:
        return curses.wrapper(
            _picker_ui,
            nodes,
            root,
            initial_destination,
            initial_include_tree,
            allow_stdout=True,
            allow_git_verbs=allow_git_verbs,
        )
    except KeyboardInterrupt:
        return None
