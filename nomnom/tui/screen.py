"""The Screen base class every TUI screen implements."""

from __future__ import annotations

import contextlib
import enum
import io
import queue
import threading

from ..errors import (
    NomnomError,
)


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
    # Where the terminal cursor belongs after a render, as (row, column), or
    # None to hide it. Set by screens that have a text input open.
    cursor_at: tuple[int, int] | None = None

    @property
    def typing(self) -> bool:
        """True while keys are going into a text input. The driver then sends
        every key to the screen, `?` included, instead of opening help."""
        return False

    def render(self, stdscr) -> None:  # pragma: no cover - curses I/O
        raise NotImplementedError

    def handle_key(self, ch: int, stdscr=None) -> ScreenAction | Screen:  # pragma: no cover
        raise NotImplementedError

    def on_idle(self, stdscr) -> ScreenAction | Screen:  # pragma: no cover
        """Called when getch() times out (the screen set a non-blocking
        timeout). Screens with background work collect its results here; the
        default is a no-op redraw."""
        return ScreenAction.CONTINUE

    def on_resume(self) -> None:
        """Called when a screen this one opened has closed and this one is on
        top again. Override to pick up what the other screen changed."""


class _Jobs:
    """Runs a screen's relay and password work off the curses thread, one job
    at a time, so the screen keeps drawing while the network is slow.

    The real driver sets `threaded` (screens do it in `render`) and calls
    `drain` from `on_idle`; the job's callbacks then run on the curses thread.
    Without `threaded` (tests, which never render) a job runs where it is
    called. `busy` is what the running job is doing, for the status line."""

    _SPINNER = "|/-\\"

    def __init__(self) -> None:
        self.busy = ""
        self.threaded = False
        self._done: queue.Queue = queue.Queue()

    def run(self, doing: str, fn, ok=None, failed=None) -> bool:
        """Start `fn`. `ok(result)` or `failed(message)` is called when it
        ends. Returns False, starting nothing, if a job is still running."""
        if self.busy:
            return False

        def work():
            with contextlib.redirect_stderr(io.StringIO()):
                return fn()

        if not self.threaded:
            try:
                result = work()
            except (NomnomError, OSError) as e:
                if failed is not None:
                    failed(str(e))
                return True
            if ok is not None:
                ok(result)
            return True

        def threaded() -> None:  # pragma: no cover - background thread
            try:
                self._done.put((ok, work()))
            except (NomnomError, OSError) as e:
                self._done.put((failed, str(e)))
            except Exception as e:  # never lose the TUI to a job
                self._done.put((failed, f"unexpected: {e}"))

        self.busy = doing
        threading.Thread(target=threaded, daemon=True).start()
        return True

    def drain(self) -> None:
        """Deliver finished jobs' results. Call on the curses thread."""
        while True:
            try:
                callback, value = self._done.get_nowait()
            except queue.Empty:
                return
            self.busy = ""
            if callback is not None:
                callback(value)

    def status(self, tick: int) -> str:
        return f"{self.busy} {self._SPINNER[tick % len(self._SPINNER)]}" if self.busy else ""
