"""The Channel screen."""

from __future__ import annotations

import curses

from ..cache import (
    _cache_drop,
)
from ..commands import (
    _join_channel,
    _refresh_channel_roster,
)
from ..errors import (
    NomnomError,
)
from ..relay import (
    _relay_delete_member,
    _the_channel,
)
from ..store import (
    _feed_ctx,
    _ik_fingerprint,
    _load_feeds_config,
    _save_feeds_config,
)
from .screen import (
    Screen,
    ScreenAction,
)
from .widgets import (
    _setup_theme,
)


class ChannelScreen(Screen):
    """Show the channel's relay + devices, and pair this device from the TUI.

    When no channel exists, the screen opens straight into 'join' mode so a
    freshly-installed device can type the channel password without dropping
    to the shell. With a channel configured it shows the relay, the device
    roster, and a re-pair / leave action.
    """

    title = "Channel"
    help_lines = [
        "r            refresh the device list from the relay",
        "j            type the channel password to (re-)pair this device",
        "l            leave the channel on this device",
        "esc / q      back to the picker",
    ]

    def __init__(self) -> None:
        self.feed = _the_channel()
        self.error = ""
        self.message = ""
        self.buf = ""
        # No channel yet → go straight to the password prompt so the TUI can
        # bootstrap a new device on its own.
        self.mode = "view" if self.feed is not None else "join"
        self.devices: list[dict] = list(self.feed.members_cache) if self.feed else []

    def render(self, stdscr) -> None:  # pragma: no cover - curses I/O
        theme = _setup_theme()
        h, w = stdscr.getmaxyx()
        try:
            stdscr.addstr(
                0,
                0,
                f" {self.title} ".ljust(max(1, w - 1)),
                theme["filter"],
            )
        except curses.error:
            pass
        if self.mode == "join":
            self._render_join(stdscr, theme, h, w)
        else:
            self._render_view(stdscr, theme, h, w)
        if self.error:
            try:
                stdscr.addstr(
                    h - 3,
                    0,
                    ("error: " + self.error)[: max(1, w - 1)],
                    theme["filter"],
                )
            except curses.error:
                pass
        if self.message:
            try:
                stdscr.addstr(
                    h - 2,
                    0,
                    self.message[: max(1, w - 1)],
                    theme["dim"],
                )
            except curses.error:
                pass
        footer = (
            "enter:join  esc:cancel"
            if self.mode == "join"
            else "r:refresh  j:re-pair  l:leave  esc/q:back"
        )
        try:
            stdscr.addstr(h - 1, 0, footer[: max(1, w - 1)], theme["dim"])
        except curses.error:
            pass

    def _render_join(self, stdscr, theme, h, w):  # pragma: no cover
        prompt = "type your channel password, then Enter:"
        masked = "*" * len(self.buf)
        try:
            stdscr.addstr(2, 2, prompt[: max(1, w - 4)], theme["dim"])
            stdscr.addstr(4, 2, masked[-(w - 4) :][: max(1, w - 4)], 0)
        except curses.error:
            pass

    def _render_view(self, stdscr, theme, h, w):  # pragma: no cover
        try:
            stdscr.addstr(2, 2, "relay (add a device with `nomnom join`):"[: w - 4], theme["dim"])
            stdscr.addstr(
                3,
                2,
                (self.feed.relay_url if self.feed else "")[: w - 4],
                0,
            )
            stdscr.addstr(5, 2, f"devices ({len(self.devices)}):"[: w - 4], 0)
        except curses.error:
            pass
        for i, m in enumerate(self.devices):
            row = 6 + i
            if row >= h - 3:
                break
            name = m.get("name", "?")
            sig_pub = m.get("identity_pubkey", "")
            fp = _ik_fingerprint(sig_pub) if sig_pub else "?"
            mine = " (you)" if (self.feed and m.get("member_id") == self.feed.member_id) else ""
            line = f"  {name:<22}  {fp}{mine}"
            try:
                stdscr.addstr(row, 0, line[: max(1, w - 1)], 0)
            except curses.error:
                pass

    def _handle_join_key(self, ch: int):
        if ch in (3, 27):  # Esc / Ctrl-C cancels
            self.buf = ""
            if self.feed is not None:
                self.mode = "view"
                return ScreenAction.CONTINUE
            return ScreenAction.BACK
        if ch in (10, 13):  # Enter submits
            password = self.buf  # verbatim: a password is not trimmed
            self.buf = ""
            if not password:
                return ScreenAction.CONTINUE
            try:
                self.feed = _join_channel(password)
            except NomnomError as e:
                self.error = str(e)
                return ScreenAction.CONTINUE
            self.devices = list(self.feed.members_cache)
            self.error = ""
            self.message = f"joined ({len(self.devices)} device(s))"
            self.mode = "view"
            return ScreenAction.CONTINUE
        if ch in (curses.KEY_BACKSPACE, 127, 8):
            self.buf = self.buf[:-1]
            return ScreenAction.CONTINUE
        if 32 <= ch < 127:
            # ASCII only: curses hands over other input a byte at a time. A
            # password with other characters goes through `nomnom join`.
            self.buf += chr(ch)
        return ScreenAction.CONTINUE

    def handle_key(self, ch: int, stdscr=None):
        if self.mode == "join":
            return self._handle_join_key(ch)
        if ch in (ord("q"), 3, 27):
            return ScreenAction.BACK
        if ch == ord("j"):
            self.mode = "join"
            self.buf = ""
            self.message = ""
            self.error = ""
        elif ch == ord("r") and self.feed is not None:
            try:
                self.devices = _refresh_channel_roster(self.feed)
                self.error = ""
                self.message = f"{len(self.devices)} device(s)"
            except NomnomError as e:
                self.error = str(e)
        elif ch == ord("l") and self.feed is not None:
            try:
                relay, auth_key, _ = _feed_ctx(self.feed)
                _relay_delete_member(
                    relay,
                    self.feed.feed_id,
                    auth_key,
                    self.feed.member_id,
                )
            except NomnomError as e:
                self.error = str(e)
                return ScreenAction.CONTINUE
            cfg = _load_feeds_config()
            cfg["feeds"] = []
            cfg["default"] = None
            _save_feeds_config(cfg)
            _cache_drop()
            self.feed = None
            self.devices = []
            self.message = "left the channel; type its password to re-pair"
            self.mode = "join"
        return ScreenAction.CONTINUE
