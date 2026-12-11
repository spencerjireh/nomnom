"""The Channel screen: this device's channel, its devices, joining and leaving."""

from __future__ import annotations

import curses

from ..commands import (
    _join_channel,
    _leave_channel,
    _refresh_channel_roster,
    _remove_device,
    _rename_device,
)
from ..relay import (
    _the_channel,
)
from ..store import (
    _ik_fingerprint,
    _load_identity,
)
from .screen import (
    Screen,
    ScreenAction,
    _Jobs,
)
from .widgets import (
    TextBuffer,
    _clip,
    _fit_footer,
    _setup_theme,
    _wrap,
)


class ChannelScreen(Screen):
    """The channel on this device: its relay and devices, with the actions
    that change them.

    With no channel it opens on the password prompt, so a new device can join
    without leaving the TUI. Anything that asks the relay, and the password
    stretch on joining, runs through `_Jobs`, so the screen never freezes.
    """

    title = "Channel"
    help_lines = [
        "j / k        move through the devices",
        "r            refresh the device list from the relay",
        "p            type the channel password (join, or join again)",
        "n            rename this device",
        "x            remove the selected device from the channel",
        "l            leave the channel on this device (asks first)",
        "esc / q      back",
    ]
    _TICK_MS = 250

    def __init__(self) -> None:
        self.feed = _the_channel()
        self.jobs = _Jobs()
        self.error = ""
        self.message = ""
        self.input = TextBuffer()
        # view | join | rename | leave | remove
        self.mode = "view" if self.feed is not None else "join"
        self.devices: list[dict] = list(self.feed.members_cache) if self.feed else []
        self.sel = 0
        self.cursor_at = None
        self._tick = 0

    @property
    def typing(self) -> bool:
        return self.mode in ("join", "rename")

    def _selected(self) -> dict | None:
        if not self.devices:
            return None
        self.sel = max(0, min(self.sel, len(self.devices) - 1))
        return self.devices[self.sel]

    def _is_me(self, member: dict) -> bool:
        return self.feed is not None and member.get("member_id") == self.feed.member_id

    # ----- what is on screen -----

    def _footer(self, w: int) -> str:
        if self.mode == "join":
            return _fit_footer(["enter:join", "esc:cancel"], w)
        if self.mode == "rename":
            return _fit_footer(["enter:rename", "esc:cancel"], w)
        if self.mode == "leave":
            return _clip("leave the channel on this device?  y:leave  n:stay", w)
        if self.mode == "remove":
            name = (self._selected() or {}).get("name", "?")
            return _clip(f"remove {name} from the channel?  y:remove  n:keep", w)
        return _fit_footer(
            ["esc:back", "?:help", "r:refresh", "n:rename", "x:remove", "p:password", "l:leave"],
            w,
        )

    def view(self, h: int, w: int) -> list[tuple[str, str]]:
        """The screen as rows of (text, style), like `FeedScreen.view`."""
        w = max(20, w)
        self.cursor_at = None
        rows: list[tuple[str, str]] = [(f" {self.title}", "filter"), ("", "")]
        if self.mode == "join":
            rows.append(("  type your channel password, then enter:", "dim"))
            rows.append(("", ""))
            rows.append(("  " + "*" * len(self.input.text), ""))
            self.cursor_at = (len(rows) - 1, 2 + self.input.pos)
            if self.feed is None:
                rows += [("", "")]
                rows += [
                    ("  " + ln, "dim")
                    for ln in _wrap(
                        "no channel yet? create one with `nomnom init`, then join it "
                        "from your other devices with the same password.",
                        w - 4,
                    )
                ]
        elif self.mode == "rename":
            rows.append(("  new name for this device:", "dim"))
            rows.append(("", ""))
            rows.append(("  " + self.input.text, ""))
            self.cursor_at = (len(rows) - 1, 2 + self.input.pos)
        else:
            rows.append(("  relay", "dim"))
            rows.append(("  " + (self.feed.relay_url if self.feed else ""), ""))
            rows += [("", ""), (f"  devices ({len(self.devices)})", "dim")]
            self._selected()  # clamp
            room = max(1, h - 2 - len(rows))
            top = max(0, min(self.sel - room // 2, len(self.devices) - room))
            for i, m in enumerate(self.devices[top : top + room], start=top):
                sig_pub = m.get("identity_pubkey", "")
                fp = _ik_fingerprint(sig_pub) if sig_pub else "?"
                mine = "  (this device)" if self._is_me(m) else ""
                line = f"  {_clip(str(m.get('name', '?')), 22):<22}  {fp}{mine}"
                rows.append((line, "cursor" if i == self.sel else ""))
        rows = [(_clip(text, w - 1), style) for text, style in rows]
        while len(rows) < h - 2:
            rows.append(("", ""))
        del rows[max(1, h - 2) :]
        message = self.jobs.status(self._tick) or self.error or self.message
        rows.append((_clip(" " + message, w - 1), "dim"))
        rows.append((self._footer(w - 1), "dim"))
        if self.cursor_at is not None and self.cursor_at[1] >= w - 1:
            self.cursor_at = (self.cursor_at[0], w - 2)
        return rows

    def render(self, stdscr) -> None:  # pragma: no cover - curses I/O
        self.jobs.threaded = True
        theme = _setup_theme()
        try:
            stdscr.timeout(self._TICK_MS)
        except curses.error:
            pass
        h, w = stdscr.getmaxyx()
        for y, (text, style) in enumerate(self.view(h, w)[:h]):
            try:
                stdscr.addstr(
                    y, 0, text.ljust(max(1, w - 1)) if y == 0 else text, theme.get(style, 0)
                )
            except curses.error:
                pass

    def on_idle(self, stdscr) -> ScreenAction:  # pragma: no cover - curses I/O
        self._tick += 1
        self.jobs.drain()
        return ScreenAction.CONTINUE

    # ----- actions -----

    def _run(self, doing: str, fn, ok) -> None:
        def failed(message: str) -> None:
            self.error = message

        self.error = self.message = ""
        self.jobs.run(doing, fn, ok, failed)

    def _set_devices(self, devices: list[dict], message: str) -> None:
        self.devices = list(devices)
        self.message = message

    def _join(self, password: str) -> None:
        def joined(feed) -> None:
            self.feed = feed
            self.mode = "view"
            self._set_devices(feed.members_cache, f"joined ({len(feed.members_cache)} device(s))")

        self._run("joining (stretching the password)", lambda: _join_channel(password), joined)

    def _rename(self, name: str) -> None:
        def renamed(new_name: str) -> None:
            self.mode = "view"
            devices = self.feed.members_cache if self.feed else []
            self._set_devices(devices, f"this device is now {new_name}")

        self._run("renaming", lambda: _rename_device(self.feed, name), renamed)

    def _leave(self) -> None:
        def left(_result) -> None:
            self.feed, self.devices = None, []
            self.message = "left the channel; type its password to join again"
            self.mode = "join"

        feed = self.feed
        if feed is not None:
            self._run("leaving", lambda: _leave_channel(feed), left)

    def _remove(self, member: dict) -> None:
        def removed(devices: list[dict]) -> None:
            name = member.get("name", "?")
            self._set_devices(devices, f"removed {name} (it can join again with the password)")

        feed = self.feed
        if feed is None:
            return

        def work() -> list[dict]:
            _remove_device(feed, member)
            return _refresh_channel_roster(feed)

        self._run("removing", work, removed)

    # ----- keys -----

    def _key_input(self, ch: int):
        if ch in (3, 27):  # esc / ctrl-c cancels
            self.input.set("")
            if self.mode == "join" and self.feed is None:
                return ScreenAction.BACK
            self.mode = "view"
        elif ch in (10, 13):
            text = self.input.text
            self.input.set("")
            if self.mode == "join":
                if text:  # verbatim: a password is not trimmed
                    self._join(text)
            elif text.strip():
                self._rename(text.strip())
            else:
                self.mode = "view"
        else:
            self.input.key(ch)
        return ScreenAction.CONTINUE

    def handle_key(self, ch: int, stdscr=None):
        if self.jobs.busy:
            return ScreenAction.CONTINUE
        if self.mode in ("join", "rename"):
            return self._key_input(ch)
        if self.mode in ("leave", "remove"):
            confirmed, was = ch in (ord("y"), ord("Y")), self.mode
            self.mode = "view"
            member = self._selected()
            if confirmed and was == "leave":
                self._leave()
            elif confirmed and member is not None:
                self._remove(member)
            return ScreenAction.CONTINUE
        if ch in (ord("q"), 3, 27):
            return ScreenAction.BACK
        self.error = self.message = ""
        if ch == ord("p"):
            self.mode = "join"
            self.input.set("")
        elif self.feed is None:
            pass
        elif ch in (curses.KEY_DOWN, ord("j")):
            self.sel += 1
        elif ch in (curses.KEY_UP, ord("k")):
            self.sel = max(0, self.sel - 1)
        elif ch == ord("r"):
            self._run(
                "refreshing",
                lambda: _refresh_channel_roster(self.feed),
                lambda devices: self._set_devices(devices, f"{len(devices)} device(s)"),
            )
        elif ch == ord("n"):
            self.mode = "rename"
            self.input.set(str(_load_identity().get("name", "")))
        elif ch == ord("l"):
            self.mode = "leave"
        elif ch == ord("x"):
            member = self._selected()
            if member is None:
                pass
            elif self._is_me(member):
                self.message = "that is this device; press l to leave the channel"
            else:
                self.mode = "remove"
        self._selected()
        return ScreenAction.CONTINUE
