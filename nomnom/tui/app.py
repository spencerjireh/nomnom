"""TUI shell: the screen loop, the more-menu and the picker loop."""

from __future__ import annotations

import contextlib
import curses
import io
import os
import sys
from pathlib import Path

from ..bundler.emit import (
    _emit_bundle,
    _run_picker_verb,
)
from ..bundler.git import (
    _is_inside_git_repo,
)
from ..bundler.gitignore import (
    load_gitignore,
)
from ..bundler.picker import (
    PICKER_MORE,
    PickResult,
    Verb,
    _picker_ui,
)
from ..bundler.scan import (
    ScanItem,
    collect_stats,
    scan_repo,
)
from ..bundler.tree import (
    Node,
    build_tree,
)
from ..bundler.types import (
    Destination,
)
from ..errors import (
    NomnomError,
)
from .channel import (
    ChannelScreen,
)
from .extensions import (
    ExtensionsScreen,
)
from .feed import (
    FeedScreen,
)
from .rebuild import (
    RebuildScreen,
)
from .screen import (
    Screen,
    ScreenAction,
)
from .state import (
    _set_tui_active,
)
from .widgets import (
    _draw_overlay,
    _modal_wait_key,
)


def show_help_modal(stdscr, lines: list[str]) -> None:  # pragma: no cover
    """Centered modal listing keybindings. Closes on any key.

    Forces stdscr.timeout(-1) (blocking) for the duration of its getch — the
    caller may have set a non-blocking timeout for a progress poll, which
    would otherwise close the modal in ~100ms before the user can read it.
    """
    body = [" nomnom keys ".center(40, "─"), *lines, "─" * 40, " press any key to close "]
    _draw_overlay(stdscr, body, min_w=40)
    _modal_wait_key(stdscr)


def _place_cursor(stdscr, at: tuple[int, int] | None) -> None:  # pragma: no cover
    """Show the terminal cursor at `at`, or hide it."""
    try:
        if at is None:
            curses.curs_set(0)
            return
        h, w = stdscr.getmaxyx()
        curses.curs_set(1)
        stdscr.move(min(at[0], h - 1), min(at[1], w - 1))
    except curses.error:
        pass


def _drive_screens(stdscr, initial: Screen) -> None:  # pragma: no cover - curses I/O
    """Drive a stack of Screen instances on an existing `stdscr` until the
    stack empties (BACK past the root) or a screen returns QUIT.

    Runs without its own `curses.wrapper`, so `_run_picker_loop` can call it
    from inside its own wrapper for a "more" excursion (curses.wrapper cannot
    nest)."""
    stdscr.keypad(True)
    stack: list[Screen] = [initial]
    while stack:
        current = stack[-1]
        stdscr.erase()
        current.render(stdscr)
        _place_cursor(stdscr, current.cursor_at)
        stdscr.refresh()
        ch = stdscr.getch()
        if ch == curses.KEY_RESIZE:
            continue
        if ch == -1:
            # Non-blocking getch timed out; the active screen set its own
            # poll interval and gets an idle tick to do work (e.g. the
            # receiver long-polls; a progress bar just redraws).
            result = current.on_idle(stdscr)
        elif ch == ord("?") and not current.typing:
            show_help_modal(stdscr, current.help_lines)
            continue
        else:
            result = current.handle_key(ch, stdscr)
        if isinstance(result, Screen):
            stack.append(result)
        elif result == ScreenAction.BACK:
            stack.pop()
            try:
                stdscr.timeout(-1)  # the screen below sets its own on render
            except curses.error:
                pass
            if stack:
                stack[-1].on_resume()
        elif result == ScreenAction.QUIT:
            return


# Verbs the file picker can't reach on its own (Bundle/Send are the picker's
# `d` destinations; Commit/PR/Item are its `v` verb cycle). These live behind
# the picker's `m` "more" overlay.
_MORE_VERBS: tuple[str, ...] = ("Feed", "Channel", "Rebuild", "Extensions")

_MORE_DESCS: dict[str, str] = {
    "Feed": "Read and write your channel's notes and files",
    "Channel": "Show the channel relay + devices; add this device",
    "Rebuild": "Reconstruct a file tree from a bundle .txt",
    "Extensions": "Edit the text/binary/name/secret lists",
}


def _open_more_verb(name: str) -> Screen:
    """Map a `_MORE_VERBS` label to the Screen to drive."""
    if name == "Feed":
        return FeedScreen()
    if name == "Channel":
        return ChannelScreen()
    if name == "Rebuild":
        return RebuildScreen()
    if name == "Extensions":
        return ExtensionsScreen()
    raise AssertionError(
        f"unmapped more-menu verb: {name!r}",
    )  # every label in _MORE_VERBS is handled above


def _more_menu(stdscr) -> str | None:  # pragma: no cover - curses I/O
    """Centered overlay listing `_MORE_VERBS`. Returns the chosen label on
    Enter, or None on Esc/q. Modeled on `_prompt_item_id`."""
    cursor = 0
    try:
        stdscr.timeout(-1)
    except curses.error:
        pass
    while True:
        body = [" more ".center(50, "─"), ""]
        for i, verb in enumerate(_MORE_VERBS):
            marker = ">" if i == cursor else " "
            body.append(f" {marker} {verb:<12} {_MORE_DESCS[verb]}")
        body.extend(["", "─" * 50, "  j/k: move   enter: open   esc: back"])
        _draw_overlay(stdscr, body)
        ch = stdscr.getch()
        if ch == -1:
            continue
        if ch in (27, 3, ord("q")):
            return None
        if ch in (curses.KEY_DOWN, ord("j")):
            cursor = (cursor + 1) % len(_MORE_VERBS)
        elif ch in (curses.KEY_UP, ord("k")):
            cursor = (cursor - 1) % len(_MORE_VERBS)
        elif ch in (10, 13):
            return _MORE_VERBS[cursor]


def _scan_to_nodes(root: Path) -> tuple[list[Node], list[ScanItem]]:
    """Scan `root` into picker nodes with the bundle defaults (gitignore
    honored, secrets skipped). Returns (nodes, file_items); callers treat an
    empty `file_items` as "nothing to pick". Shared by the bare-picker entry
    and the post-excursion rescan so their scan behavior can't drift."""
    gi = load_gitignore(root)
    items = scan_repo(root, gi, skip_secrets=True)
    file_items = [it for it in items if not it.is_dir]
    if not file_items:
        return [], []
    stats = collect_stats(root, items)
    return build_tree(items, stats=stats), file_items


def _emit_picker_result(stdscr, result: PickResult, root: Path):
    """Run the picker's chosen action (bundle emit or git verb) with stdout/
    stderr captured so curses keeps the screen. Returns (messages, error,
    banner): `messages` = captured status lines, `error` = non-empty on
    failure, `banner` = a one-line notice for the next picker render.

    stdout/stderr are redirected so the handlers' progress prints don't
    corrupt the display."""
    repo_name = root.name
    if result.verb == Verb.BUNDLE and not result.selected:
        return [], "", "no files selected."

    messages: list[str] = []
    error = ""
    out_buf = io.StringIO()
    err_buf = io.StringIO()
    rc = 0
    try:
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            if result.verb == Verb.BUNDLE:
                rc, lines = _emit_bundle(
                    repo_name,
                    root,
                    sorted(result.selected),
                    result.include_tree,
                    result.destination,
                )
                messages = list(lines)
            else:
                rc = _run_picker_verb(result, root, include_diff=False)
    except NomnomError as e:
        error = str(e)
    captured = (err_buf.getvalue() + out_buf.getvalue()).rstrip("\n")
    if captured:
        messages += captured.splitlines()
    if rc != 0 and not error and messages:
        error = messages[-1]
    banner = error or (messages[-1] if messages else "done.")
    return messages, error, banner


def _result_modal(stdscr, messages: list[str], error: str) -> None:  # pragma: no cover - curses I/O
    """Blocking modal showing an action's full (possibly multi-line) output.

    The picker's status row only fits one line, so failures and multi-line
    notices get the whole message here rather than a truncated one-liner."""
    title = " error " if error else " result "
    body = [title.center(50, "─"), *messages, "─" * 50, " press any key to continue "]
    _draw_overlay(stdscr, body)
    _modal_wait_key(stdscr)


def _run_picker_loop(
    stdscr, root: Path, nodes: list[Node]
) -> None:  # pragma: no cover - curses I/O
    """Interactive home: run the file picker, emit on Enter, and loop back
    into the picker with the selection intact. `q` exits; `m` opens the "more"
    overlay and drives the chosen Screen, then returns to the picker."""
    destination = Destination.FILE
    include_tree = True
    verb = Verb.BUNDLE
    banner: str | None = None
    allow_git = _is_inside_git_repo(root)
    while True:
        result = _picker_ui(
            stdscr,
            nodes,
            root=root,
            initial_destination=destination,
            initial_include_tree=include_tree,
            allow_stdout=False,
            allow_git_verbs=allow_git,
            allow_more=True,
            banner=banner,
            initial_verb=verb,
        )
        if result is None:  # q → quit the app
            return
        if result is PICKER_MORE:
            choice = _more_menu(stdscr)
            if choice is not None:
                _drive_screens(stdscr, _open_more_verb(choice))
                # Rescan so the picker reflects filesystem/exclude changes the
                # excursion made: Rebuild writes files into cwd;
                # Extensions can add secret/binary patterns that must drop
                # files from the next bundle. Keep the old nodes if the rescan
                # comes back empty (would otherwise busy-loop on an empty list).
                if choice in ("Rebuild", "Extensions"):
                    fresh, files = _scan_to_nodes(root)
                    if files:
                        nodes = fresh
            banner = None
            # The next _picker_ui call re-asserts timeout/keypad/curs_set on
            # entry, so no terminal-state fixups are needed here.
            continue
        messages, error, banner = _emit_picker_result(stdscr, result, root)
        # Surface multi-line output / failures in full; the one-line banner
        # alone would truncate them to the last line.
        if error or len(messages) > 1:
            _result_modal(stdscr, messages or [banner], error)
        # Destination/tree/verb reset inside _picker_ui each call; carry them
        # forward so a second action doesn't silently revert to file/bundle.
        destination = result.destination
        include_tree = result.include_tree
        verb = result.verb


def _scan_for_picker(root: Path) -> tuple[list[Node], str]:
    """Scan `root` for the picker, outside curses so progress can print.
    Returns (nodes, "") or ([], why there is nothing to pick)."""
    if not root.name:
        return [], f"cannot derive a repo name from {root}"
    try:
        print(f"scanning {root} ...", file=sys.stderr)
        nodes, files = _scan_to_nodes(root)
    except NomnomError as e:
        return [], str(e)
    if not files:
        # A picker with no file nodes returns at once and would busy-loop.
        hint = " (for git context: nomnom commit / pr / item)" if _is_inside_git_repo(root) else ""
        return [], f"no files to bundle in {root.name}{hint}"
    return nodes, ""


def _run_home(root: Path) -> int:  # pragma: no cover - curses I/O
    """The interactive home, what bare `nomnom` opens: the feed. `b` there
    goes to the bundler's file picker on `root`; quitting the picker comes
    back to the feed."""
    os.environ.setdefault("ESCDELAY", "25")  # esc should not wait a second
    note = ""
    try:
        while True:
            home = FeedScreen(home=True)
            if note:
                home.status = note
            _set_tui_active(True)
            try:
                curses.wrapper(_drive_screens, home)
            finally:
                _set_tui_active(False)
            if home.want != "bundle":
                return 0
            nodes, note = _scan_for_picker(root)
            if not nodes:
                continue
            _set_tui_active(True)
            try:
                curses.wrapper(_run_picker_loop, root, nodes)
            finally:
                _set_tui_active(False)
    except KeyboardInterrupt:
        return 130
    except NomnomError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
