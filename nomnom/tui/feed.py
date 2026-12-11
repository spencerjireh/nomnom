"""The Feed screen: the TUI's home."""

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
    _short_id,
)
from ..feed_commands import (
    _edit_in_editor,
)
from ..posting import (
    _feed_post,
    _no_channel_hint,
    _refresh_roster,
)
from ..relay import (
    _RELAY_DEFAULT_WAIT_MS,
    _relay_get_feed_meta,
    _relay_list_posts,
    _the_channel,
)
from ..store import (
    _feed_ctx,
)
from .channel import (
    ChannelScreen,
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

_SIDE_W = 28  # the left pane, when the terminal is wide enough for one
_SIDE_MIN_W = 96


class FeedScreen(Screen):
    """The channel as a feed: read, search, write, edit, pin, delete, save.

    Opens on the device's cached copy, so it shows at once and works without
    the relay. A background thread long-polls the relay for changes, turns
    them into cache steps (`_sync_rows`) and queues them; `on_idle` applies
    them to the list and the cache on the curses thread. Things this device
    does (post, edit, pin, delete, save) also run on a thread, so the screen
    keeps drawing while the network is slow, and their effect comes back
    through the sync path: the list only ever shows what the relay holds.

    As the home screen (`home=True`) it also leads to the channel screen (`c`)
    and the repo bundler (`b`); `want` says which the user asked for when the
    screen closes.
    """

    title = "Feed"
    help_lines = [
        "j / k        move            g / G     first / last",
        "enter        open the post   esc       back",
        "n            new post        e         edit the post's text",
        "p            pin / unpin     d         delete (asks first)",
        "s            save the post's files into the current directory",
        "/            search the text, file names and authors",
        "r            reconnect       c         channel and devices",
        "writing:  ctrl-d = publish, esc = cancel, ctrl-e = open in $EDITOR",
        "          ctrl-t = attach a file (new posts)",
        "          arrows, home / end, ctrl-w, ctrl-u, ctrl-k edit the text",
    ]
    _TICK_MS = 250
    _RETRY_S = 2.0
    _THROTTLED_S = 60.0

    def __init__(self, *, home: bool = False) -> None:
        self.home = home
        self.want = ""  # "bundle" when the user asked for the bundler
        self.jobs = _Jobs()
        self._open()

    def _open(self) -> None:
        self.feed = _the_channel()
        self.posts: dict[str, dict] = {}
        self.cursor = 0
        self.db = None
        # list | detail | compose | edit | attach | confirm | discard
        self.mode = "list"
        self.sel = 0
        self.scroll = 0  # first visible line in detail mode
        self.search = TextBuffer()
        self.searching = False
        self.editor = TextBuffer(multiline=True)  # text being written
        self.draft = ""  # an abandoned new post, offered back on `n`
        self.attach: list[str] = []
        self.path = TextBuffer()
        self.editing: dict | None = None
        self.status = ""
        self.error = ""
        self.link = "connecting"  # connecting | live | offline | throttled | stopped
        self.meta: dict | None = None  # {used, quota} from the relay
        self.cursor_at = None
        self._tick = 0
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

    # The text inputs, as plain strings.

    @property
    def buf(self) -> str:
        return self.editor.text

    @buf.setter
    def buf(self, text: str) -> None:
        self.editor.set(text)

    @property
    def query(self) -> str:
        return self.search.text

    @query.setter
    def query(self, text: str) -> None:
        self.search.set(text)

    @property
    def path_buf(self) -> str:
        return self.path.text

    @path_buf.setter
    def path_buf(self, text: str) -> None:
        self.path.set(text)

    @property
    def busy(self) -> str:
        return self.jobs.busy

    @property
    def typing(self) -> bool:
        return self.searching or self.mode in ("compose", "edit", "attach")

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

    def _who(self, post: dict) -> str:
        return "you" if post["smid"] == self.feed.member_id else post["sender"]

    def _detail_lines(self, post: dict, width: int) -> list[str]:
        head = f"{self._who(post)} · {_fmt_when(post['pa'])}"
        if post["ea"]:
            head += f" · edited {_fmt_when(post['ea'])}"
        if post["pinned"]:
            head += " · pinned"
        lines = [head, f"id {_short_id(post['sid'])}", ""]
        for para in post["text"].split("\n"):
            lines += _wrap(para, width) if para.strip() else [""]
        if post["att"]:
            lines += ["", f"files ({len(post['att'])}), s to save:"]
            lines += [f"  {a['fn']}  {_fmt_size(a['fs'])}" for a in post["att"]]
        return lines

    def _link_text(self) -> str:
        return {
            "connecting": "connecting...",
            "live": "live",
            "offline": "offline, retrying",
            "throttled": "locked out, waiting",
            "stopped": "not connected (r to retry)",
        }[self.link]

    def _side(self, h: int) -> list[tuple[str, str]]:
        """The left pane: connection, search, devices, storage."""
        rows: list[tuple[str, str]] = [(" nomnom", "filter"), (f" {self._link_text()}", "dim")]
        rows += [("", ""), (" search  /", "dim")]
        rows.append((f"  {self.query}" if self.query else "  (everything)", ""))
        devices = [m for m in self.feed.members_cache if isinstance(m, dict)]
        rows += [("", ""), (f" devices ({len(devices)})  c", "dim")]
        for m in devices:
            mine = " (you)" if m.get("member_id") == self.feed.member_id else ""
            rows.append((f"  {m.get('name', '?')}{mine}", ""))
        used, quota = (int((self.meta or {}).get(k, 0)) for k in ("used", "quota"))
        if quota > 0:
            rows += [("", ""), (" storage", "dim")]
            rows.append((f"  {_fmt_size(used)} of {_fmt_size(quota)}", ""))
        return [(_clip(t, _SIDE_W - 1), st) for t, st in rows[:h]]

    def _list_rows(self, posts: list[dict], body_h: int, w: int) -> list[tuple[str, str]]:
        """The post list with a "pinned" heading over pinned posts, windowed
        so the selected post is on screen."""
        items: list[tuple[str, int]] = []  # (heading, -1) or ("", index into posts)
        labelled = not self.query and any(p["pinned"] for p in posts)
        for i, p in enumerate(posts):
            if labelled and i == 0:
                items.append((" pinned", -1))
            if labelled and i > 0 and posts[i - 1]["pinned"] and not p["pinned"]:
                items.append((" everything else", -1))
            items.append(("", i))
        at = next(n for n, (_, i) in enumerate(items) if i == self.sel)
        top = max(0, min(at - body_h // 2, len(items) - body_h))
        rows: list[tuple[str, str]] = []
        for heading, i in items[top : top + body_h]:
            if i < 0:
                rows.append((heading, "dim"))
                continue
            p = posts[i]
            mark = "*" if p["pinned"] else " "
            who = f"{_clip(self._who(p), 12):<12}"
            line = f" {mark} {_fmt_when(p['pa'])}  {who}  {_post_summary(p)}"
            rows.append((_clip(line, w - 1), "cursor" if i == self.sel else ""))
        return rows

    def _footer(self, w: int) -> str:
        if self.feed is None:
            parts = ["c:set up or join", "b:bundle a repo", "q:quit"] if self.home else []
            return _fit_footer(parts or ["esc/q:back"], w)
        if self.mode == "confirm":
            return _clip("delete this post from every device?  y:delete  n:keep", w)
        if self.mode == "discard":
            return _clip("discard your changes?  y:discard  n:keep editing", w)
        if self.mode in ("compose", "edit"):
            parts = ["ctrl-d:publish", "esc:cancel"]
            parts += ["ctrl-t:attach"] if self.mode == "compose" else []
            return _fit_footer(parts + ["ctrl-e:$EDITOR"], w)
        if self.mode == "attach":
            return _fit_footer(["enter:attach", "esc:cancel"], w)
        if self.searching:
            return _fit_footer(["enter:keep filter", "esc:clear"], w)
        if self.mode == "detail":
            return _fit_footer(
                ["esc:back", "?:help", "j/k:scroll", "e:edit", "p:pin", "d:delete", "s:save files"],
                w,
            )
        parts = ["?:help", "n:new", "enter:open", "/:search"]
        parts += ["q:quit"] if self.home else ["q:back"]
        parts += ["e:edit", "p:pin", "d:delete", "s:save", "c:channel"]
        parts += ["b:bundle"] if self.home else []
        return _fit_footer(parts, w)

    def view(self, h: int, w: int) -> list[tuple[str, str]]:
        """The screen as rows of (text, style) for an h x w terminal, top to
        bottom. Style is a `_setup_theme` key or "". Pure, so it is testable
        without curses; `render` only paints it. Also sets `cursor_at`."""
        w = max(20, w)
        self.cursor_at = None
        side = self._side(h - 2) if self.feed is not None and w >= _SIDE_MIN_W else []
        left = _SIDE_W if side else 0
        mw = w - left  # width of the main column
        rows: list[tuple[str, str]] = []
        posts = self.visible()
        count = f"{len(posts)} of {len(self.posts)}" if self.query else f"{len(self.posts)}"
        title = f" {self.title} · {count} post{'' if len(self.posts) == 1 else 's'}"
        if not side and self.feed is not None and self.link != "live":
            title += f" · {self._link_text()}"
        if self.query or self.searching:
            title += f" · /{self.query}"
            if self.searching:
                self.cursor_at = (0, left + len(title) - len(self.query) + self.search.pos)
        rows.append((title, "filter"))
        body_h = max(1, h - 3)

        if self.feed is None:
            rows += [("", "")] + [("  " + ln, "") for ln in _wrap(self.error, mw - 4)]
            if self.home:
                rows += [
                    ("", ""),
                    ("  c   set up a channel, or join yours with its password", "dim"),
                    ("  b   bundle a repo into one text file for an LLM", "dim"),
                ]
        elif self.mode in ("compose", "edit", "attach", "discard"):
            what = "edit post" if self.editing is not None else "new post"
            rows.append((f" {what}", "dim"))
            lines, crow, ccol = self.editor.layout(mw - 4)
            extra = len(self.attach) + (2 if self.mode == "attach" else 0)
            room = max(1, body_h - 1 - extra)
            top = max(0, min(crow - room + 1, len(lines) - room)) if crow >= room else 0
            rows += [("  " + ln, "") for ln in lines[top : top + room]]
            if self.mode in ("compose", "edit"):
                self.cursor_at = (2 + crow - top, left + 2 + ccol)
            rows += [(f"  + {Path(p).name}", "dim") for p in self.attach]
            if self.mode == "attach":
                prompt = "  file to attach: "
                rows += [("", ""), (prompt + self.path_buf, "")]
                self.cursor_at = (len(rows) - 1, left + len(prompt) + self.path.pos)
        elif self.mode in ("detail", "confirm") and self.current() is not None:
            lines = self._detail_lines(self.current(), mw - 4)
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
            rows += self._list_rows(posts, body_h, mw)

        rows = [(_clip(text, mw - 1), style) for text, style in rows]
        while len(rows) < h - 2:
            rows.append(("", ""))
        del rows[max(1, h - 2) :]
        if side:
            pad = [("", "")] * (len(rows) - len(side))
            rows = [
                (f"{st:<{_SIDE_W - 1}}|{t}", style or sstyle)
                for (st, sstyle), (t, style) in zip(side + pad, rows)
            ]
        message = self.error if self.feed is not None and self.error else self.status
        message = self.jobs.status(self._tick) or message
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

    # ----- sync -----

    def _sync_worker(
        self, held: dict[str, dict], cursor: int
    ) -> None:  # pragma: no cover - background thread/IO
        """Long-poll for changes and queue them as cache steps. Network and
        crypto only; the list and the cache are touched on the curses thread."""
        relay, auth_key, feed_key = _feed_ctx(self.feed)

        def side_info() -> None:
            # The roster and storage figures for the left pane. Best effort.
            try:
                _refresh_roster(self.feed, relay, auth_key)
                self._queue.put(("meta", _relay_get_feed_meta(relay, self.feed.feed_id, auth_key)))
            except (NomnomAuthError, NomnomRateLimited):
                raise
            except NomnomError:
                pass

        with contextlib.redirect_stderr(io.StringIO()):
            wait = 0  # the first ask returns at once, so "syncing" can clear
            while not self._stop.is_set():
                try:
                    side_info()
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
                    self._queue.put(("throttled", str(e)))
                    if self._stop.wait(max(self._THROTTLED_S, float(e.retry_after))):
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

    def _start_sync(self) -> None:  # pragma: no cover - starts a thread
        self._stop = threading.Event()
        self.link = "connecting"
        self._thread = threading.Thread(
            target=self._sync_worker,
            args=(dict(self.posts), self.cursor),
            daemon=True,
        )
        self._thread.start()

    def _take(self, kind: str, payload) -> None:
        """Apply one message from a background thread."""
        if kind == "changes":
            put, remove, cursor, had_rows = payload
            self.apply_changes(put, remove, cursor)
            self.error = ""
            self.link = "live"
            if self.status.startswith(("syncing", "offline")) or had_rows:
                self.status = "up to date"
        elif kind == "meta":
            self.meta = payload
        else:
            self.error = payload
            self.link = {"error": "offline", "throttled": "throttled"}.get(kind, "stopped")

    def on_idle(self, stdscr) -> ScreenAction:  # pragma: no cover - curses I/O
        self._tick += 1
        self.jobs.drain()
        if self.feed is None:
            return ScreenAction.CONTINUE
        if self._thread is None and not self._stop.is_set():
            self._start_sync()
        while True:
            try:
                kind, payload = self._queue.get_nowait()
            except queue.Empty:
                break
            self._take(kind, payload)
        return ScreenAction.CONTINUE

    # ----- actions -----

    def _run(self, doing: str, done: str, fn, then=None) -> None:
        """Do something that talks to the relay, off the curses thread.
        `then(result)` runs after success; failure becomes the error line."""

        def ok(result) -> None:
            self.status = done
            if then is not None:
                then(result)

        def failed(message: str) -> None:
            self.error = message

        self.error = ""
        if not self.jobs.run(doing, fn, ok, failed):
            self.status = f"still {self.jobs.busy}"

    def _close(self) -> None:
        self._stop.set()
        if self.db is not None:
            try:
                self.db.close()
            except Exception:
                pass
            self.db = None

    def _leave(self, stdscr) -> ScreenAction:
        self._close()
        if stdscr is not None:
            try:
                stdscr.timeout(-1)
            except curses.error:
                pass
        return ScreenAction.BACK

    def on_resume(self) -> None:
        """Back from the channel screen: the device may have joined or left."""
        now = _the_channel()
        if (now.feed_id if now else None) != (self.feed.feed_id if self.feed else None):
            self._close()
            self._open()
        elif now is not None:
            self.feed.members_cache = now.members_cache

    def _to_list(self) -> None:
        self.mode, self.editing = "list", None
        self.editor.set("")

    def _publish(self) -> None:
        text = self.buf.strip()
        if self.mode == "edit":
            post = self.editing
            if text == post["text"]:
                self._to_list()
                self.status = "no changes"
                return
            self._run(
                "saving",
                "saved",
                lambda: _feed_edit(self.feed, post, text),
                lambda _r: self._to_list(),
            )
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

        def posted(result) -> None:
            self._to_list()
            self.draft, self.attach = "", []
            self._jump_to = result[0]

        self._run("posting", "posted", lambda: _feed_post(self.feed, text, files), posted)

    def _open_editor(self, stdscr) -> None:  # pragma: no cover - leaves curses
        if stdscr is None:
            return
        curses.endwin()
        try:
            text = _edit_in_editor(self.buf)
        finally:
            stdscr.refresh()
        if text is None:
            self.error = "set $EDITOR (or $VISUAL) to write in your own editor."
        else:
            self.editor.set(text.rstrip("\n"))

    def _key_writing(self, ch: int, stdscr=None) -> ScreenAction:
        if self.busy:
            return ScreenAction.CONTINUE  # publishing; the text stays until it lands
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
                self.path.key(ch)
            return ScreenAction.CONTINUE
        if ch == 27:
            if self.mode == "edit" and self.buf.strip() != self.editing["text"]:
                self.mode = "discard"  # ask before throwing an edit away
                return ScreenAction.CONTINUE
            if self.mode == "compose":
                self.draft = self.buf  # offered back by the next `n`
                self.status = "draft kept; n to continue it" if self.buf.strip() else ""
            self._to_list()
            self.error = ""
        elif ch == 4:  # ctrl-d
            self._publish()
        elif ch == 5:  # ctrl-e
            self._open_editor(stdscr)
        elif ch == 20 and self.mode == "compose":  # ctrl-t
            self.mode, self.path_buf = "attach", ""
        else:
            self.editor.key(ch)
        return ScreenAction.CONTINUE

    def _key_no_channel(self, ch: int, stdscr):
        if self.home and ch == ord("c"):
            return ChannelScreen()
        if self.home and ch == ord("b"):
            self.want = "bundle"
            return self._leave(stdscr)
        return self._leave(stdscr) if ch in (ord("q"), 3, 27) else ScreenAction.CONTINUE

    def handle_key(self, ch: int, stdscr=None):
        if self.feed is None:
            return self._key_no_channel(ch, stdscr)
        if self.mode in ("compose", "edit", "attach"):
            return self._key_writing(ch, stdscr)
        if self.mode == "discard":
            if ch in (ord("y"), ord("Y")):
                self._to_list()
                self.status = "changes discarded"
            else:
                self.mode = "edit"
            return ScreenAction.CONTINUE
        if self.searching:
            if ch in (10, 13):
                self.searching = False
            elif ch == 27:
                self.searching, self.query = False, ""
            else:
                self.search.key(ch)
            self.sel = 0
            return ScreenAction.CONTINUE
        post = self.current()
        if self.mode == "confirm":
            self.mode = "list"
            if ch in (ord("y"), ord("Y")) and post is not None:

                def gone(_result) -> None:
                    # Do not wait for the relay to say so: it accepted, it is gone.
                    self.apply_changes([], [post["sid"]], self.cursor)
                    self.status = "deleted"

                self._run("deleting", "deleted", lambda: _feed_delete(self.feed, post), gone)
            return ScreenAction.CONTINUE
        if ch in (3, ord("q")):
            return self._leave(stdscr)
        if ch == 27:
            if self.mode == "detail":
                self.mode, self.scroll = "list", 0
            elif self.query:
                self.query, self.sel = "", 0
            elif not self.home:
                return self._leave(stdscr)
            return ScreenAction.CONTINUE
        self.error = ""
        if ch == ord("n"):
            self.mode, self.buf, self.editing = "compose", self.draft, None
        elif ch == ord("/"):
            self.mode, self.searching, self.scroll = "list", True, 0
        elif ch == ord("c"):
            return ChannelScreen()
        elif ch == ord("b") and self.home:
            self.want = "bundle"
            return self._leave(stdscr)
        elif ch == ord("r"):
            if self.link in ("live", "connecting"):
                self.status = "already connected"
            else:
                self._stop.set()
                self._thread = None
                self._stop = threading.Event()  # on_idle starts a fresh worker
                self.link, self.status = "connecting", "reconnecting..."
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
        elif ch in (ord("g"), curses.KEY_HOME) and self.mode == "list":
            self.sel = 0
        elif ch in (ord("G"), curses.KEY_END) and self.mode == "list":
            self.sel = max(0, len(self.visible()) - 1)
        elif post is None:
            pass
        elif ch in (10, 13) and self.mode == "list":
            self.mode, self.scroll = "detail", 0
        elif ch == ord("e"):
            self.mode, self.editing, self.buf = "edit", post, post["text"]
        elif ch == ord("p"):
            want = not post["pinned"]
            self._run(
                "pinning" if want else "unpinning",
                "pinned" if want else "unpinned",
                lambda: _feed_set_pinned(self.feed, post, want),
            )
        elif ch == ord("d"):
            self.mode = "confirm"
        elif ch == ord("s"):
            if not post["att"]:
                self.status = "this post has no files"
            else:

                def saved(paths) -> None:
                    self.status = "saved " + ", ".join(p.name for p in paths)

                self._run(
                    "downloading",
                    "",
                    lambda: _feed_save_attachments(self.feed, post, Path.cwd()),
                    saved,
                )
        self.current()  # clamp the selection
        return ScreenAction.CONTINUE
