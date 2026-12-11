"""The Feed screen."""

from __future__ import annotations

import contextlib
import curses
import io
import queue
import threading
from pathlib import Path

from ..bundler.scan import (
    _fmt_size,
)
from ..cache import (
    _cache_apply,
    _cache_load,
    _cache_open,
    _sync_rows,
)
from ..crypto import (
    _POST_MAX_ATTACHMENTS,
)
from ..errors import (
    NomnomAuthError,
    NomnomError,
    NomnomRateLimited,
)
from ..feed import (
    _feed_delete,
    _feed_edit,
    _feed_filter,
    _feed_save_attachments,
    _feed_set_pinned,
    _feed_sorted,
    _fmt_when,
    _post_summary,
)
from ..posting import (
    _feed_post,
    _no_channel_hint,
    _refresh_roster,
)
from ..relay import (
    _RELAY_DEFAULT_WAIT_MS,
    _relay_list_posts,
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
    _apply_filter_key,
    _clip,
    _setup_theme,
    _utf8_key,
    _wrap,
)


class FeedScreen(Screen):
    """The channel as a feed: read, search, write, edit, pin, delete, save.

    Opens on the device's cached copy, so it shows at once and works without
    the relay. A background thread long-polls the relay for changes, turns
    them into cache steps (`_sync_rows`) and queues them; `on_idle` applies
    them to the list and the cache on the curses thread. Things this device
    does (post, edit, pin, delete) go straight to the relay and come back
    through that same path, so the list only ever shows what the relay holds.
    """

    title = "Feed"
    help_lines = [
        "j / k        move            g / G     first / last",
        "enter        open the post   esc       back",
        "n            new post        e         edit the post's text",
        "p            pin / unpin     d         delete (asks first)",
        "s            save the post's files into the current directory",
        "/            search the text, file names and authors",
        "writing:  enter = new line, ctrl-d = publish, esc = cancel",
        "          ctrl-t = attach a file (new posts)",
    ]
    _TICK_MS = 250
    _RETRY_S = 2.0
    _THROTTLED_S = 60.0

    def __init__(self) -> None:
        self.feed = _the_channel()
        self.posts: dict[str, dict] = {}
        self.cursor = 0
        self.db = None
        self.mode = "list"  # list | detail | compose | edit | attach | confirm
        self.sel = 0
        self.scroll = 0  # first visible line in detail mode
        self.query = ""
        self.searching = False
        self.buf = ""  # text being written (compose / edit)
        self.draft = ""  # an abandoned new post, offered back on `n`
        self.attach: list[str] = []
        self.path_buf = ""
        self.editing: dict | None = None
        self.status = ""
        self.error = ""
        self._pending = b""
        self._jump_to: str | None = None  # a post just written here; select it on arrival
        self._queue: queue.Queue = queue.Queue()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        if self.feed is None:
            self.error = _no_channel_hint()
            return
        try:
            self.db = _cache_open()
            self.posts, self.cursor = _cache_load(self.db, self.feed.feed_id)
        except Exception as e:  # a broken cache must not take the feed down
            self.db = None
            self.status = f"cache unavailable ({e}); nothing will be kept offline"
        if not self.status:
            self.status = "syncing..."

    # ----- what is on screen -----

    def visible(self) -> list[dict]:
        return _feed_filter(_feed_sorted(self.posts.values()), self.query)

    def current(self) -> dict | None:
        posts = self.visible()
        if not posts:
            return None
        self.sel = max(0, min(self.sel, len(posts) - 1))
        return posts[self.sel]

    def _select(self, sid: str | None) -> None:
        """Keep the cursor on the same post when the list changes under it."""
        if sid is None:
            return
        for i, p in enumerate(self.visible()):
            if p["sid"] == sid:
                self.sel = i
                return

    def _detail_lines(self, post: dict, width: int) -> list[str]:
        who = "you" if post["smid"] == self.feed.member_id else post["sender"]
        head = f"{who} · {_fmt_when(post['pa'])}"
        if post["ea"]:
            head += f" · edited {_fmt_when(post['ea'])}"
        if post["pinned"]:
            head += " · pinned"
        lines = [head, ""]
        for para in post["text"].split("\n"):
            lines += _wrap(para, width) if para.strip() else [""]
        if post["att"]:
            lines.append("")
            lines += [f"+ {a['fn']} ({_fmt_size(a['fs'])})" for a in post["att"]]
        return lines

    def view(self, h: int, w: int) -> list[tuple[str, str]]:
        """The screen as rows of (text, style) for an h x w terminal, top to
        bottom. Style is a `_setup_theme` key or "". Pure, so it is testable
        without curses; `render` only paints it."""
        w = max(20, w)
        rows: list[tuple[str, str]] = []
        posts = self.visible()
        count = f"{len(posts)} of {len(self.posts)}" if self.query else f"{len(self.posts)}"
        title = f" {self.title} · {count} post{'' if len(self.posts) == 1 else 's'}"
        if self.query or self.searching:
            title += f" · /{self.query}{'_' if self.searching else ''}"
        rows.append((title, "filter"))
        body_h = max(1, h - 3)

        if self.feed is None:
            rows += [("", "")] + [(ln, "dim") for ln in _wrap(self.error, w - 4)]
        elif self.mode in ("compose", "edit", "attach"):
            what = "new post" if self.mode != "edit" else "edit post"
            rows.append((f" {what}: enter = new line, ctrl-d = publish, esc = cancel", "dim"))
            text_lines = (self.buf + "_").split("\n")
            wrapped: list[str] = []
            for ln in text_lines:
                wrapped += _wrap(ln, w - 4) if ln.strip() else [ln]
            room = max(1, body_h - 2 - len(self.attach) - (2 if self.mode == "attach" else 0))
            rows += [("  " + ln, "") for ln in wrapped[-room:]]
            rows += [(f"  + {Path(p).name}", "dim") for p in self.attach]
            if self.mode == "attach":
                rows += [("", ""), (f"  file to attach: {self.path_buf}_", "cursor")]
        elif self.mode in ("detail", "confirm") and self.current() is not None:
            lines = self._detail_lines(self.current(), w - 4)
            self.scroll = max(0, min(self.scroll, max(0, len(lines) - body_h)))
            rows += [("  " + ln, "") for ln in lines[self.scroll : self.scroll + body_h]]
        elif not posts:
            empty = (
                "no posts match."
                if self.posts
                else "nothing here yet. press n to write the first post."
            )
            rows += [("", ""), ("  " + empty, "dim")]
        else:
            self.sel = max(0, min(self.sel, len(posts) - 1))
            # Keep the selection on screen: scroll the window, not the list.
            top = max(0, min(self.sel - body_h // 2, len(posts) - body_h))
            for i, p in enumerate(posts[top : top + body_h], start=top):
                who = "you" if p["smid"] == self.feed.member_id else p["sender"]
                mark = "*" if p["pinned"] else " "
                line = f"{mark} {_fmt_when(p['pa'])}  {_clip(who, 12):<12}  {_post_summary(p)}"
                rows.append((_clip(" " + line, w - 1), "cursor" if i == self.sel else ""))

        rows = [(_clip(text, w - 1), style) for text, style in rows]
        while len(rows) < h - 2:
            rows.append(("", ""))
        del rows[max(1, h - 2) :]
        message = self.error if self.feed is not None and self.error else self.status
        rows.append((_clip(" " + message, w - 1), "dim"))
        if self.feed is None:
            footer = "esc/q:back"
        elif self.mode == "confirm":
            footer = "delete this post from every device?  y:delete  n:keep"
        elif self.mode in ("compose", "edit"):
            footer = "ctrl-d:publish  esc:cancel" + (
                "  ctrl-t:attach" if self.mode == "compose" else ""
            )
        elif self.mode == "attach":
            footer = "enter:attach  esc:cancel"
        elif self.searching:
            footer = "enter:keep filter  esc:clear"
        elif self.mode == "detail":
            footer = "j/k:scroll  e:edit  p:pin  d:delete  s:save files  esc:back"
        else:
            footer = "enter:open  n:new  e:edit  p:pin  d:delete  s:save  /:search  ?:help  q:back"
        rows.append((_clip(footer, w - 1), "dim"))
        return rows

    def render(self, stdscr) -> None:  # pragma: no cover - curses I/O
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

    # ----- sync -----

    def _sync_worker(
        self, held: dict[str, dict], cursor: int
    ) -> None:  # pragma: no cover - background thread/IO
        """Long-poll for changes and queue them as cache steps. Network and
        crypto only; the list and the cache are touched on the curses thread."""
        relay, auth_key, feed_key = _feed_ctx(self.feed)
        with contextlib.redirect_stderr(io.StringIO()):
            _refresh_roster(self.feed, relay, auth_key)
            wait = 0  # the first ask returns at once, so "syncing" can clear
            while not self._stop.is_set():
                try:
                    rows = _relay_list_posts(
                        relay,
                        self.feed.feed_id,
                        auth_key,
                        since_seq=cursor,
                        wait_ms=wait,
                    )
                    put, remove, cursor, complete = _sync_rows(
                        self.feed,
                        relay,
                        auth_key,
                        feed_key,
                        rows,
                        cursor,
                        held,
                    )
                except NomnomAuthError as e:
                    self._queue.put(("fatal", str(e)))
                    return
                except NomnomRateLimited as e:
                    self._queue.put(("error", str(e)))
                    if self._stop.wait(self._THROTTLED_S):
                        return
                    continue
                except NomnomError as e:
                    self._queue.put(("error", f"offline: {e}"))
                    if self._stop.wait(self._RETRY_S):
                        return
                    continue
                except Exception as e:  # keep the TUI alive on unexpected faults
                    self._queue.put(("fatal", str(e)))
                    return
                for sid in remove:
                    held.pop(sid, None)
                for p in put:
                    held[p["sid"]] = p
                self._queue.put(("changes", (put, remove, cursor, bool(rows))))
                wait = _RELAY_DEFAULT_WAIT_MS if not rows or complete else 0
                if not complete and self._stop.wait(self._RETRY_S):
                    return

    def apply_changes(self, put: list[dict], remove: list[str], cursor: int) -> None:
        """Fold one sync step into the list and the cache."""
        keep = (self.current() or {}).get("sid")
        for sid in remove:
            self.posts.pop(sid, None)
        for p in put:
            self.posts[p["sid"]] = p
        self.cursor = max(self.cursor, cursor)
        if self.db is not None:
            try:
                _cache_apply(self.db, self.feed.feed_id, put=put, remove=remove, cursor=cursor)
            except Exception as e:
                self.status = f"could not write the cache: {e}"
        if self._jump_to is not None and any(p["sid"] == self._jump_to for p in put):
            keep, self._jump_to = self._jump_to, None
        self._select(keep)
        if self.mode in ("detail", "confirm") and keep in remove:
            self.mode = "list"
            self.status = "that post was deleted on another device"
        if self.editing is not None and self.editing["sid"] in remove:
            self.status = "the post you are editing was deleted on another device"

    def on_idle(self, stdscr) -> ScreenAction:  # pragma: no cover - curses I/O
        if self.feed is None:
            return ScreenAction.CONTINUE
        if self._thread is None and not self._stop.is_set():
            self._thread = threading.Thread(
                target=self._sync_worker,
                args=(dict(self.posts), self.cursor),
                daemon=True,
            )
            self._thread.start()
        while True:
            try:
                kind, payload = self._queue.get_nowait()
            except queue.Empty:
                break
            if kind == "changes":
                put, remove, cursor, had_rows = payload
                self.apply_changes(put, remove, cursor)
                self.error = ""
                if self.status.startswith(("syncing", "offline")) or had_rows:
                    self.status = "up to date"
            else:
                self.error = payload
        return ScreenAction.CONTINUE

    # ----- keys -----

    def _act(self, what: str, fn) -> bool:
        """Run a relay action, turning failure into a line on screen."""
        self.error = ""
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                fn()
        except (NomnomError, OSError) as e:
            self.error = str(e)
            return False
        self.status = what
        return True

    def _leave(self, stdscr) -> ScreenAction:
        self._stop.set()
        if self.db is not None:
            try:
                self.db.close()
            except Exception:
                pass
            self.db = None
        if stdscr is not None:
            try:
                stdscr.timeout(-1)
            except curses.error:
                pass
        return ScreenAction.BACK

    def _type(self, ch: int, buf: str) -> str:
        """Apply a typing key to a one-line or multi-line buffer."""
        if ch in (curses.KEY_BACKSPACE, 127, 8):
            return buf[:-1]
        if 32 <= ch < 127:
            return buf + chr(ch)
        if 128 <= ch < 256:
            self._pending, text = _utf8_key(self._pending, ch)
            return buf + text
        return buf

    def _publish(self) -> None:
        text = self.buf.strip()
        if self.mode == "edit":
            post = self.editing
            if text == post["text"]:
                self.mode, self.editing, self.status = "list", None, "no changes"
                return
            if self._act("saved", lambda: _feed_edit(self.feed, post, text)):
                self.mode, self.editing, self.buf = "list", None, ""
            return
        files: list[tuple[str, bytes]] = []
        try:
            for p in self.attach:
                files.append((Path(p).name, Path(p).read_bytes()))
        except OSError as e:
            self.error = f"cannot read {p}: {e}"
            return
        if not text and not files:
            self.error = "nothing to post yet."
            return
        made: list = []
        if self._act("posted", lambda: made.append(_feed_post(self.feed, text, files))):
            self.mode, self.buf, self.draft, self.attach = "list", "", "", []
            self._jump_to = made[0][0]

    def _key_writing(self, ch: int) -> ScreenAction:
        if self.mode == "attach":
            if ch == 27:
                self.mode, self.path_buf = "compose", ""
            elif ch in (10, 13):
                p = Path(self.path_buf.strip()).expanduser()
                if not self.path_buf.strip():
                    self.mode = "compose"
                elif not p.is_file():
                    self.error = f"not a file: {p}"
                elif len(self.attach) >= _POST_MAX_ATTACHMENTS:
                    self.error = f"a post holds at most {_POST_MAX_ATTACHMENTS} files."
                else:
                    self.attach.append(str(p))
                    self.mode, self.path_buf, self.error = "compose", "", ""
            else:
                self.path_buf = self._type(ch, self.path_buf)
            return ScreenAction.CONTINUE
        if ch == 27:
            if self.mode == "compose":
                self.draft = self.buf  # offered back by the next `n`
                self.status = "draft kept; n to continue it" if self.buf.strip() else ""
            self.mode, self.editing, self.buf, self.error = "list", None, "", ""
        elif ch == 4:  # ctrl-d
            self._publish()
        elif ch == 20 and self.mode == "compose":  # ctrl-t
            self.mode, self.path_buf = "attach", ""
        elif ch in (10, 13):
            self.buf += "\n"
        elif ch == 9:
            self.buf += "  "
        else:
            self.buf = self._type(ch, self.buf)
        return ScreenAction.CONTINUE

    def handle_key(self, ch: int, stdscr=None):
        if self.feed is None:
            return self._leave(stdscr) if ch in (ord("q"), 3, 27) else ScreenAction.CONTINUE
        if self.mode in ("compose", "edit", "attach"):
            return self._key_writing(ch)
        if self.searching:
            if 128 <= ch < 256:
                self.query = self._type(ch, self.query)
            else:
                self.searching, self.query = _apply_filter_key(ch, True, self.query)
            self.sel = 0
            return ScreenAction.CONTINUE
        post = self.current()
        if self.mode == "confirm":
            if ch in (ord("y"), ord("Y")) and post is not None:
                if self._act("deleted", lambda: _feed_delete(self.feed, post)):
                    # Do not wait for the relay to say so: it is gone.
                    self.apply_changes([], [post["sid"]], self.cursor)
                    self.status = "deleted"
            self.mode = "list"
            return ScreenAction.CONTINUE
        if ch in (3, ord("q")):
            return self._leave(stdscr)
        if ch == 27:
            if self.mode == "detail":
                self.mode, self.scroll = "list", 0
            elif self.query:
                self.query, self.sel = "", 0
            else:
                return self._leave(stdscr)
            return ScreenAction.CONTINUE
        self.error = ""
        if ch == ord("n"):
            self.mode, self.buf, self.editing = "compose", self.draft, None
        elif ch == ord("/"):
            self.mode, self.searching, self.scroll = "list", True, 0
        elif ch in (curses.KEY_DOWN, ord("j")):
            if self.mode == "detail":
                self.scroll += 1
            else:
                self.sel += 1
        elif ch in (curses.KEY_UP, ord("k")):
            if self.mode == "detail":
                self.scroll = max(0, self.scroll - 1)
            else:
                self.sel = max(0, self.sel - 1)
        elif ch == ord("g") and self.mode == "list":
            self.sel = 0
        elif ch == ord("G") and self.mode == "list":
            self.sel = max(0, len(self.visible()) - 1)
        elif post is None:
            pass
        elif ch in (10, 13) and self.mode == "list":
            self.mode, self.scroll = "detail", 0
        elif ch == ord("e"):
            self.mode, self.editing, self.buf = "edit", post, post["text"]
        elif ch == ord("p"):
            want = not post["pinned"]
            self._act(
                "pinned" if want else "unpinned",
                lambda: _feed_set_pinned(self.feed, post, want),
            )
        elif ch == ord("d"):
            self.mode = "confirm"
        elif ch == ord("s"):
            if not post["att"]:
                self.status = "this post has no files"
            else:
                saved: list[Path] = []
                if self._act(
                    "",
                    lambda: saved.extend(
                        _feed_save_attachments(self.feed, post, Path.cwd()),
                    ),
                ):
                    self.status = "saved " + ", ".join(p.name for p in saved)
        self.current()  # clamp the selection
        return ScreenAction.CONTINUE
