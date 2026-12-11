"""The Receive screen."""

from __future__ import annotations

import contextlib
import curses
import io
import queue
import threading

from ..errors import (
    NomnomAuthError,
    NomnomError,
    NomnomRateLimited,
    NomnomTransportError,
)
from ..posting import (
    _mark_seen,
    _new_posts,
    _no_channel_hint,
    _receive_one_post,
    _receive_persist_seq,
    _refresh_roster,
)
from ..relay import (
    _RELAY_DEFAULT_WAIT_MS,
    _relay_list_feed_slots,
    _the_channel,
)
from ..store import (
    _feed_ctx,
)
from .screen import (
    Screen,
    ScreenAction,
)
from .widgets import (
    _setup_theme,
    _wrap,
)


class ReceiveScreen(Screen):
    """Watch your channel for incoming posts, writing each to cwd.

    A background daemon thread runs the relay's 30 s long-poll and drops each
    batch of new posts on a queue; `on_idle` (the curses thread) drains the
    queue and does the fetch/verify/write — keeping all curses work on the
    main thread. The worker waits for `_drained` before re-listing so the
    cursor it polls from is the one the main thread has advanced to. Keys stay
    responsive; Esc/q stops.
    """

    title = "Receive"
    help_lines = [
        "watching your channel; files land in the current directory",
        "esc / q     stop and return to the picker",
    ]
    _TICK_MS = 250  # curses getch timeout: drain the queue, redraw
    _RETRY_S = 2.0  # worker backoff after a relay error
    _THROTTLED_S = 60.0  # worker backoff when the relay says rate-limited

    def __init__(self) -> None:
        self.received: list[str] = []
        self.status = ""
        self.error = ""
        self.feed = _the_channel()
        self.relay: dict = {}
        self.auth_key = b""
        self.feed_key = b""
        self.last_seq = 0
        self._queue: queue.Queue = queue.Queue()
        self._stop = threading.Event()
        self._drained = threading.Event()  # main -> worker: batch consumed
        self._thread: threading.Thread | None = None
        if self.feed is None:
            self.error = _no_channel_hint()
            return
        self.relay, self.auth_key, self.feed_key = _feed_ctx(self.feed)
        self.last_seq = self.feed.last_seq
        self.status = "watching your channel..."

    def render(self, stdscr) -> None:  # pragma: no cover - curses I/O
        theme = _setup_theme()
        try:
            stdscr.timeout(self._TICK_MS)
        except curses.error:
            pass
        h, w = stdscr.getmaxyx()
        try:
            stdscr.addstr(0, 0, f" {self.title} ".ljust(max(1, w - 1)), theme["filter"])
        except curses.error:
            pass
        if self.error:
            for i, line in enumerate(_wrap(self.error, max(10, w - 4))):
                try:
                    stdscr.addstr(2 + i, 2, line, theme["dim"])
                except curses.error:
                    pass
        else:
            if not self.received:
                try:
                    stdscr.addstr(2, 2, "nothing received yet — waiting...", theme["dim"])
                except curses.error:
                    pass
            # Show the most recent arrivals that fit.
            visible = self.received[-(h - 5) :] if h > 6 else self.received[-1:]
            for i, line in enumerate(visible):
                row = 2 + i
                if row >= h - 2:
                    break
                try:
                    stdscr.addstr(row, 2, line[: max(1, w - 3)], 0)
                except curses.error:
                    pass
            if self.status:
                try:
                    stdscr.addstr(h - 2, 2, self.status[: max(1, w - 3)], theme["dim"])
                except curses.error:
                    pass
        footer = "esc/q:stop  ?:help" if not self.error else "esc/q:back"
        try:
            stdscr.addstr(h - 1, 0, footer[: max(1, w - 1)], theme["dim"])
        except curses.error:
            pass

    def _poll_worker(self) -> None:  # pragma: no cover - background thread/IO
        """Long-poll the post index onto the queue. Network I/O only — all
        curses/decrypt work stays on the main (curses) thread."""
        while not self._stop.is_set():
            try:
                slots = _relay_list_feed_slots(
                    self.relay,
                    self.feed.feed_id,
                    self.auth_key,
                    since_seq=self.last_seq,
                    wait_ms=_RELAY_DEFAULT_WAIT_MS,
                )
            except NomnomAuthError as e:
                # The channel is gone or the keys are wrong. Asking again
                # cannot help and each try is counted against this network.
                self._queue.put(("error", str(e)))
                return
            except NomnomRateLimited as e:
                self._queue.put(("error", str(e)))
                if self._stop.wait(self._THROTTLED_S):
                    return
                continue
            except NomnomError as e:
                self._queue.put(("error", str(e)))
                if self._stop.wait(self._RETRY_S):
                    return
                continue
            except Exception as e:  # keep the TUI alive on unexpected faults
                self._queue.put(("error", str(e)))
                return
            if not slots:
                continue
            # Hand the batch over and wait until the main thread has advanced
            # last_seq before re-listing, or we'd re-fetch the same posts.
            self._drained.clear()
            self._queue.put(("slots", slots))
            self._drained.wait()

    def _ensure_worker(self) -> None:  # pragma: no cover - curses I/O
        if self._thread is None and not self._stop.is_set():
            self._thread = threading.Thread(target=self._poll_worker, daemon=True)
            self._thread.start()

    def _handle_slot(self, slot_id: str, rev: int = 1) -> bool:  # pragma: no cover - curses I/O
        """Fetch/verify/write one slot. Caller wraps this in redirect_stderr
        so narration stays off-screen.

        False only on a transient fetch failure (NomnomTransportError): the
        caller then leaves the cursor put so the post is re-listed. Anything
        else — landed, own post, or a permanent rejection — is advance-safe."""
        # Updates self.feed.members_cache in place (TUI intentionally doesn't
        # persist per-slot; ReceiveScreen persists the cursor separately).
        _refresh_roster(self.feed, self.relay, self.auth_key)
        try:
            res = _receive_one_post(
                feed=self.feed,
                relay=self.relay,
                auth_key=self.auth_key,
                feed_key=self.feed_key,
                slot_id=slot_id,
                rev=rev,
            )
        except (NomnomTransportError, NomnomAuthError, NomnomRateLimited) as e:
            self.status = f"relay error: {e} (retrying)"
            return False
        except (NomnomError, OSError) as e:
            self.status = f"dropped a post: {e}"
            return True
        if res is not None:
            for fn, nbytes, out_path in res["files"]:
                self.received.append(
                    f"{fn} ({nbytes:,} bytes) from {res['sender']} -> {out_path}",
                )
                self.status = f"received {fn!r}"
            if res["text"].strip():
                first = res["text"].strip().splitlines()[0]
                self.received.append(f"note from {res['sender']}: {first}")
                self.status = f"note from {res['sender']}"
        return True

    def _persist_seq(self) -> None:  # pragma: no cover - curses I/O
        _receive_persist_seq(self.feed, self.last_seq)

    def on_idle(self, stdscr) -> ScreenAction:  # pragma: no cover - curses I/O
        if self.feed is None:
            return ScreenAction.CONTINUE
        self._ensure_worker()
        # Drain whatever the worker queued since the last tick.
        items = []
        while True:
            try:
                items.append(self._queue.get_nowait())
            except queue.Empty:
                break
        if not items:
            return ScreenAction.CONTINUE
        # Redirect stderr: the feed helpers narrate to it, which would corrupt
        # curses.
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            for kind, payload in items:
                if kind == "error":
                    self.status = f"relay error: {payload}"
                    continue
                for seq, slot_id, rev, fresh in _new_posts(
                    payload, self.last_seq
                ):  # kind == "slots"
                    if fresh and slot_id not in self.feed.seen_slots:
                        if not self._handle_slot(slot_id, rev):
                            break  # leave the cursor put; the worker re-lists
                    if fresh:
                        _mark_seen(self.feed, slot_id)
                    self.last_seq = seq
        self._persist_seq()
        self._drained.set()
        return ScreenAction.CONTINUE

    def handle_key(self, ch: int, stdscr=None):
        if ch in (ord("q"), 3, 27):
            self._stop.set()  # wind the worker down (daemon; exits on next wake)
            self._drained.set()  # unblock a worker parked on a handed-over batch
            if stdscr is not None:
                try:
                    stdscr.timeout(-1)
                except curses.error:
                    pass
            return ScreenAction.BACK
        return ScreenAction.CONTINUE
