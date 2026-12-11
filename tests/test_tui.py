"""Curses screens, driven through their pure view and key handlers."""

from __future__ import annotations

import curses
from pathlib import Path

import pytest

from ._target import nomnom
from .support import (
    _cached,
    _make_feed,
)

# ---------- more menu (picker "m" excursions) ----------


class TestMoreMenu:
    def test_more_verbs_are_the_non_picker_verbs(self):
        # Bundle/Send are the picker's `d` destinations; Commit/PR/Item are its
        # `v` cycle; those must NOT be in the "more" overlay.
        for excluded in ("Bundle", "Send", "Commit", "PR", "Item"):
            assert excluded not in nomnom._MORE_VERBS
        assert nomnom._MORE_VERBS == ("Feed", "Channel", "Rebuild", "Extensions")

    def test_open_more_verb_mapping(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        expected = {
            "Feed": nomnom.FeedScreen,
            "Channel": nomnom.ChannelScreen,
            "Rebuild": nomnom.RebuildScreen,
            "Extensions": nomnom.ExtensionsScreen,
        }
        for name, cls in expected.items():
            screen = nomnom._open_more_verb(name)
            assert isinstance(screen, cls)
            assert isinstance(screen, nomnom.Screen)

    def test_open_more_verb_unknown_raises(self):
        with pytest.raises(AssertionError):
            nomnom._open_more_verb("Bundle")


class TestRebuildScreen:
    def _make_bundle(self, tmp_path, repo="r", files=(("a.py", "x\n"),)) -> Path:
        body = (
            f"This is a packed representation of selected files from {repo}, "
            "bundled on 2026-05-23T10:00:00.\n\n"
        )
        for rel, content in files:
            body += f'<file path="{rel}">\n{content}</file>\n\n'
        p = tmp_path / "bundle.txt"
        p.write_text(body, encoding="utf-8")
        return p

    def test_parse_populates_files(self, tmp_path, monkeypatch):
        bundle = self._make_bundle(tmp_path)
        monkeypatch.chdir(tmp_path)
        s = nomnom.RebuildScreen()
        s.path_buf = str(bundle)
        s._parse()
        assert s.step == "preview"
        assert s.repo_name == "r"
        assert [rel for rel, _ in s.files] == ["a.py"]
        assert s.target is not None

    def test_parse_invalid_path_records_error(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        s = nomnom.RebuildScreen()
        s.path_buf = str(tmp_path / "missing.txt")
        s._parse()
        assert s.step == "input"
        assert "not a file" in s.error

    def test_write_creates_files(self, tmp_path, monkeypatch):
        bundle = self._make_bundle(tmp_path, files=(("a.py", "hi\n"),))
        cwd = tmp_path / "out"
        cwd.mkdir()
        monkeypatch.chdir(cwd)
        s = nomnom.RebuildScreen()
        s.path_buf = str(bundle)
        s._parse()
        s._write()
        assert s.step == "done"
        assert (cwd / "r" / "a.py").read_text().rstrip("\n") == "hi"

    def test_q_in_input_returns_back(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        s = nomnom.RebuildScreen()
        assert s.handle_key(ord("q")) == nomnom.ScreenAction.BACK


class TestExtensionsScreen:
    def test_loads_all_four_sections(self):
        s = nomnom.ExtensionsScreen()
        labels = [section[0] for section in s.sections]
        assert labels == [
            "Text extensions",
            "Binary extensions",
            "Known text names",
            "Secret patterns",
        ]

    def test_section_tuple_carries_kind(self):
        s = nomnom.ExtensionsScreen()
        kinds = [section[1] for section in s.sections]
        assert kinds == ["text", "binary", "name", "secret"]

    def test_known_text_extension_present(self):
        s = nomnom.ExtensionsScreen()
        text_section = next(
            entries for label, _kind, entries in s.sections if label == "Text extensions"
        )
        assert ".py" in text_section

    def test_q_returns_back(self):
        s = nomnom.ExtensionsScreen()
        assert s.handle_key(ord("q")) == nomnom.ScreenAction.BACK

    def test_h_l_switch_sections(self):
        s = nomnom.ExtensionsScreen()
        assert s.section_cursor == 0
        s.handle_key(ord("l"))
        assert s.section_cursor == 1
        s.handle_key(ord("h"))
        assert s.section_cursor == 0

    def test_j_k_move_within_section(self):
        s = nomnom.ExtensionsScreen()
        _, _, entries = s._current()
        assert len(entries) > 1
        s.handle_key(ord("j"))
        assert s.entry_cursor == 1
        s.handle_key(ord("k"))
        assert s.entry_cursor == 0

    def test_a_enters_add_step(self):
        s = nomnom.ExtensionsScreen()
        s.handle_key(ord("a"))
        assert s.step == "add"
        s.handle_key(ord("."))
        s.handle_key(ord("x"))
        s.handle_key(ord("y"))
        s.handle_key(ord("z"))
        assert s.add_buf == ".xyz"

    def test_add_dispatches_to_register_values(self, monkeypatch):
        called: dict = {}

        def fake_register(kind, values, *, remove=False, path=None):
            called["kind"] = kind
            called["values"] = list(values)
            called["remove"] = remove
            return nomnom.RegisterResult(
                target_name="TEXT_EXTENSIONS",
                added=list(values),
                wrote=True,
            )

        monkeypatch.setattr(nomnom, "register_values", fake_register)
        # Make _load_sections cheap so it doesn't reflect real globals.
        monkeypatch.setattr(
            nomnom.ExtensionsScreen,
            "_load_sections",
            classmethod(
                lambda cls: [
                    ("Text extensions", "text", [".py"]),
                    ("Binary extensions", "binary", []),
                    ("Known text names", "name", []),
                    ("Secret patterns", "secret", []),
                ]
            ),
        )
        s = nomnom.ExtensionsScreen()
        s.step = "add"
        s.add_buf = ".pyx"
        s.handle_key(10)  # Enter
        assert called == {"kind": "text", "values": [".pyx"], "remove": False}
        assert s.step == "view"

    def test_add_empty_value_keeps_step(self, monkeypatch):
        s = nomnom.ExtensionsScreen()
        s.step = "add"
        s.add_buf = ""
        s.handle_key(10)
        assert s.step == "add"
        assert "empty" in s.error

    def test_add_esc_cancels(self):
        s = nomnom.ExtensionsScreen()
        s.step = "add"
        s.add_buf = ".pyx"
        s.handle_key(27)
        assert s.step == "view"
        assert s.add_buf == ""

    def test_delete_without_stdscr_skips_confirm(self, monkeypatch):
        # When stdscr is None (tests), confirm modal is skipped and the
        # delete proceeds — verifies the dispatch path. (Real usage always
        # has stdscr.)
        removed: dict = {}

        def fake_register(kind, values, *, remove=False, path=None):
            removed["kind"] = kind
            removed["values"] = list(values)
            removed["remove"] = remove
            return nomnom.RegisterResult(
                target_name="TEXT_EXTENSIONS",
                removed=list(values),
                wrote=True,
            )

        monkeypatch.setattr(nomnom, "register_values", fake_register)
        monkeypatch.setattr(
            nomnom.ExtensionsScreen,
            "_load_sections",
            classmethod(
                lambda cls: [
                    ("Text extensions", "text", [".py"]),
                    ("Binary extensions", "binary", []),
                    ("Known text names", "name", []),
                    ("Secret patterns", "secret", []),
                ]
            ),
        )
        s = nomnom.ExtensionsScreen()
        s.handle_key(ord("d"), stdscr=None)
        assert removed == {"kind": "text", "values": [".py"], "remove": True}


class TestChannelScreen:
    def _seed_channel(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        cfg = nomnom._empty_feeds_config()
        cfg["feeds"] = [_make_feed(name=nomnom._CHANNEL_NAME)]
        cfg["default"] = nomnom._CHANNEL_NAME
        nomnom._save_feeds_config(cfg)

    def test_no_channel_opens_in_join_mode(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        screen = nomnom.ChannelScreen()
        assert screen.feed is None
        assert screen.mode == "join"

    def test_with_channel_opens_in_view_mode(self, tmp_path, monkeypatch):
        self._seed_channel(tmp_path, monkeypatch)
        screen = nomnom.ChannelScreen()
        assert screen.feed is not None
        assert screen.mode == "view"

    def test_esc_returns_back_from_view(self, tmp_path, monkeypatch):
        self._seed_channel(tmp_path, monkeypatch)
        screen = nomnom.ChannelScreen()
        assert screen.handle_key(27) == nomnom.ScreenAction.BACK
        assert screen.handle_key(ord("q")) == nomnom.ScreenAction.BACK

    def test_join_mode_types_and_submits(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        captured = {}

        def fake_join(password):
            captured["password"] = password
            cfg = nomnom._empty_feeds_config()
            feed = _make_feed(name=nomnom._CHANNEL_NAME)
            cfg["feeds"] = [feed]
            cfg["default"] = nomnom._CHANNEL_NAME
            nomnom._save_feeds_config(cfg)
            return feed

        monkeypatch.setattr(nomnom, "_join_channel", fake_join)
        screen = nomnom.ChannelScreen()  # starts in join mode (no channel)
        for c in " my pass word ":
            screen.handle_key(ord(c))
        screen.handle_key(10)  # Enter
        # Verbatim: a password is never trimmed.
        assert captured["password"] == " my pass word "
        assert screen.mode == "view"
        assert screen.feed is not None

    def test_join_mode_reports_error(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))

        def boom(password):
            raise nomnom.NomnomError("relay 404")

        monkeypatch.setattr(nomnom, "_join_channel", boom)
        screen = nomnom.ChannelScreen()
        for c in "wrong password":
            screen.handle_key(ord(c))
        screen.handle_key(10)
        assert "relay 404" in screen.error
        assert screen.mode == "join"  # stays so the user can retry

    def test_esc_from_join_with_no_channel_goes_back(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        screen = nomnom.ChannelScreen()
        assert screen.handle_key(27) == nomnom.ScreenAction.BACK


class TestFeedScreen:
    """The TUI feed, driven by key codes. The background sync thread is not
    started (nothing calls on_idle); `sync` stands in for it."""

    CTRL_D, CTRL_T, ESC, ENTER = 4, 20, 27, 10

    def sync(self, screen):
        before = dict(screen.posts)
        posts = dict(screen.posts)
        db = nomnom._cache_open(nomnom._cache_path().with_name("scratch.db"))
        try:
            nomnom._cache_apply(
                db, screen.feed.feed_id, put=list(before.values()), cursor=screen.cursor
            )
            cursor, _ = nomnom._feed_sync(screen.feed, db, posts, screen.cursor)
        finally:
            db.close()
            nomnom._cache_path().with_name("scratch.db").unlink()
        put = [p for sid, p in posts.items() if before.get(sid) != p]
        remove = [sid for sid in before if sid not in posts]
        screen.apply_changes(put, remove, cursor)

    def keys(self, screen, text):
        for c in text:
            screen.handle_key(ord(c))

    def text(self, screen, h=24, w=80):
        rows = screen.view(h, w)
        assert len(rows) == h and all(len(t) <= w for t, _ in rows)
        return "\n".join(t for t, _ in rows)

    def test_without_a_channel_it_explains_and_backs_out(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        screen = nomnom.FeedScreen()
        assert "no channel yet" in self.text(screen)
        assert screen.handle_key(ord("n")) == nomnom.ScreenAction.CONTINUE
        assert screen.mode == "list"
        assert screen.handle_key(self.ESC) == nomnom.ScreenAction.BACK

    def test_write_a_post_and_see_it(self, feed_pair):
        screen = nomnom.FeedScreen()
        assert "nothing here yet" in self.text(screen)
        screen.handle_key(ord("n"))
        self.keys(screen, "hello #world")
        screen.handle_key(self.ENTER)
        self.keys(screen, "line two")
        assert "hello #world" in self.text(screen) and "new post" in self.text(screen)
        screen.handle_key(self.CTRL_D)
        assert (screen.mode, screen.status, screen.error) == ("list", "posted", "")
        self.sync(screen)
        [post] = screen.posts.values()
        assert post["text"] == "hello #world\nline two"

        # A second post becomes the selected one when it arrives.
        screen.handle_key(ord("n"))
        self.keys(screen, "newest")
        screen.handle_key(self.CTRL_D)
        self.sync(screen)
        assert screen.current()["text"] == "newest"
        nomnom._feed_delete(screen.feed, screen.current())
        self.sync(screen)
        assert "hello #world" in self.text(screen) and "1 post" in self.text(screen)

        # Open it: the whole text shows.
        screen.handle_key(self.ENTER)
        assert screen.mode == "detail"
        assert "line two" in self.text(screen) and "you ·" in self.text(screen)
        screen.handle_key(self.ESC)
        assert screen.mode == "list"

    def test_opens_on_the_cache_with_no_relay(self, feed_pair, monkeypatch):
        screen = nomnom.FeedScreen()
        screen.handle_key(ord("n"))
        self.keys(screen, "kept offline")
        screen.handle_key(self.CTRL_D)
        self.sync(screen)
        screen.handle_key(ord("q"))

        monkeypatch.setattr(nomnom, "_feed_request", lambda *a, **k: pytest.fail("contacted"))
        again = nomnom.FeedScreen()
        assert "kept offline" in self.text(again)
        assert again.cursor == screen.cursor > 0

    def test_escape_keeps_a_draft_for_next_time(self, feed_pair):
        screen = nomnom.FeedScreen()
        screen.handle_key(ord("n"))
        self.keys(screen, "half a thought")
        screen.handle_key(self.ESC)
        assert screen.mode == "list" and "draft kept" in screen.status
        screen.handle_key(ord("n"))
        assert screen.buf == "half a thought"
        screen.handle_key(127)
        assert screen.buf == "half a though"

    def test_publishing_nothing_is_refused_and_a_relay_error_keeps_the_text(
        self, feed_pair, monkeypatch
    ):
        screen = nomnom.FeedScreen()
        screen.handle_key(ord("n"))
        screen.handle_key(self.CTRL_D)
        assert screen.mode == "compose" and "nothing to post" in screen.error
        self.keys(screen, "important")
        monkeypatch.setattr(
            nomnom,
            "_feed_post",
            lambda *a, **k: (_ for _ in ()).throw(nomnom.NomnomError("your channel is full")),
        )
        screen.handle_key(self.CTRL_D)
        assert screen.mode == "compose" and screen.buf == "important"
        assert "channel is full" in self.text(screen)

    def test_non_ascii_typing(self, feed_pair):
        screen = nomnom.FeedScreen()
        screen.handle_key(ord("n"))
        for b in "café 日本".encode():
            screen.handle_key(b)
        assert screen.buf == "café 日本"

    def test_attach_a_file_to_a_new_post(self, feed_pair, tmp_path):
        f = tmp_path / "pic.png"
        f.write_bytes(b"\x89PNG")
        screen = nomnom.FeedScreen()
        screen.handle_key(ord("n"))
        screen.handle_key(self.CTRL_T)
        assert screen.mode == "attach"
        self.keys(screen, "/no/such/file")
        screen.handle_key(self.ENTER)
        assert screen.mode == "attach" and "not a file" in screen.error
        screen.path_buf = ""
        self.keys(screen, str(f))
        assert "file to attach" in self.text(screen)
        screen.handle_key(self.ENTER)
        assert screen.mode == "compose" and screen.attach == [str(f)]
        assert "+ pic.png" in self.text(screen)
        screen.handle_key(self.CTRL_D)  # files alone are a post
        assert screen.status == "posted" and screen.attach == []
        self.sync(screen)
        [post] = screen.posts.values()
        assert [(a["fn"], a["fs"]) for a in post["att"]] == [("pic.png", 4)]
        assert "pic.png" in self.text(screen)

    def test_edit_pin_delete(self, feed_pair):
        _, _, alice, _ = feed_pair
        nomnom._feed_post(alice, "older", [])
        sid, _ = nomnom._feed_post(alice, "newer", [])
        screen = nomnom.FeedScreen()
        self.sync(screen)
        # Make the order certain whatever second the two posts landed in.
        screen.posts[sid]["pa"] += 10
        assert screen.current()["sid"] == sid

        screen.handle_key(ord("e"))
        assert (screen.mode, screen.buf) == ("edit", "newer")
        self.keys(screen, " and better")
        screen.handle_key(self.CTRL_D)
        assert (screen.mode, screen.status) == ("list", "saved")
        self.sync(screen)
        assert screen.posts[sid]["text"] == "newer and better"
        assert screen.posts[sid]["rev"] == 2

        # An edit that changes nothing sends nothing.
        screen._select(sid)
        screen.handle_key(ord("e"))
        screen.handle_key(self.CTRL_D)
        assert screen.status == "no changes"

        screen.handle_key(ord("p"))
        assert screen.status == "pinned"
        self.sync(screen)
        assert screen.posts[sid]["pinned"] is True
        assert self.text(screen).splitlines()[1].startswith(" * ")
        screen._select(sid)
        screen.handle_key(ord("p"))
        self.sync(screen)
        assert screen.posts[sid]["pinned"] is False

        # Delete asks first; anything but y keeps the post.
        screen._select(sid)
        screen.handle_key(ord("d"))
        assert screen.mode == "confirm" and "every device" in self.text(screen)
        screen.handle_key(ord("n"))
        assert screen.mode == "list" and sid in screen.posts
        screen.handle_key(ord("d"))
        screen.handle_key(ord("y"))
        assert sid not in screen.posts and screen.status == "deleted"
        assert sid not in nomnom._cache_load(screen.db, alice.feed_id)[0]
        self.sync(screen)
        assert [p["text"] for p in screen.posts.values()] == ["older"]

    def test_an_edit_that_lost_a_race_says_so_and_keeps_the_text(self, feed_pair):
        _, _, alice, _ = feed_pair
        sid, _ = nomnom._feed_post(alice, "v1", [])
        screen = nomnom.FeedScreen()
        self.sync(screen)
        nomnom._feed_edit(alice, dict(screen.posts[sid]), "v2 from elsewhere")
        screen.handle_key(ord("e"))
        self.keys(screen, " mine")
        screen.handle_key(self.CTRL_D)
        assert screen.mode == "edit" and screen.buf == "v1 mine"
        assert "changed on another device" in screen.error

    def test_search(self, feed_pair):
        _, _, alice, _ = feed_pair
        for text in ("groceries #errands", "invoice due #work/billing", "call mum"):
            nomnom._feed_post(alice, text, [])
        screen = nomnom.FeedScreen()
        self.sync(screen)
        screen.handle_key(ord("/"))
        self.keys(screen, "#work")
        assert [p["text"] for p in screen.visible()] == ["invoice due #work/billing"]
        assert "1 of 3" in self.text(screen) and "/#work_" in self.text(screen)
        screen.handle_key(self.ENTER)  # keep the filter, leave the box
        assert not screen.searching and screen.query == "#work"
        # Keys act on the filtered list again.
        screen.handle_key(self.ENTER)
        assert screen.mode == "detail" and "invoice due" in self.text(screen)
        screen.handle_key(self.ESC)
        screen.handle_key(self.ESC)  # first esc in the list clears the filter
        assert screen.query == "" and len(screen.visible()) == 3
        screen.handle_key(ord("/"))
        self.keys(screen, "zzz")
        assert "no posts match" in self.text(screen)
        screen.handle_key(self.ESC)
        assert screen.query == ""
        assert screen.handle_key(self.ESC) == nomnom.ScreenAction.BACK

    def test_moving_and_scrolling_stay_in_bounds(self, feed_pair):
        _, _, alice, _ = feed_pair
        for i in range(30):
            nomnom._feed_post(alice, f"note {i:02d}", [])
        screen = nomnom.FeedScreen()
        self.sync(screen)
        screen.handle_key(curses.KEY_UP)
        assert screen.sel == 0
        for _ in range(100):
            screen.handle_key(ord("j"))
        assert screen.sel == 29
        # The selected row is on screen even in a short terminal.
        rows = screen.view(10, 60)
        assert [style for _, style in rows].count("cursor") == 1
        screen.handle_key(ord("g"))
        assert screen.sel == 0
        screen.handle_key(ord("G"))
        assert screen.sel == 29
        # A tiny terminal still renders.
        assert len(screen.view(4, 10)) == 4

    def test_the_cursor_follows_its_post_when_the_list_changes(self, feed_pair):
        _, _, alice, _ = feed_pair
        a, _ = nomnom._feed_post(alice, "a", [])
        screen = nomnom.FeedScreen()
        self.sync(screen)
        assert screen.current()["sid"] == a
        screen.apply_changes(
            [_cached("newer", pa=screen.posts[a]["pa"] + 100)], [], screen.cursor + 1
        )
        assert screen.current()["sid"] == a and screen.sel == 1

    def test_a_post_deleted_elsewhere_closes_its_detail_view(self, feed_pair):
        _, _, alice, _ = feed_pair
        a, _ = nomnom._feed_post(alice, "a", [])
        screen = nomnom.FeedScreen()
        self.sync(screen)
        screen.handle_key(self.ENTER)
        screen.apply_changes([], [a], screen.cursor + 1)
        assert screen.mode == "list" and "deleted on another device" in screen.status

    def test_save_files(self, feed_pair, tmp_path, monkeypatch):
        _, _, alice, _ = feed_pair
        nomnom._feed_post(alice, "with file", [("a.txt", b"alpha")])
        screen = nomnom.FeedScreen()
        self.sync(screen)
        out = tmp_path / "out"
        out.mkdir()
        monkeypatch.chdir(out)
        screen.handle_key(ord("s"))
        assert screen.status == "saved a.txt"
        assert (out / "a.txt").read_bytes() == b"alpha"

    def test_leaving_the_channel_drops_the_cache(self, feed_pair, monkeypatch):
        _, _, alice, _ = feed_pair
        nomnom._feed_post(alice, "x", [])
        feed = nomnom.FeedScreen()
        self.sync(feed)
        feed.handle_key(ord("q"))
        assert nomnom._cache_path().exists()
        nomnom.ChannelScreen().handle_key(ord("l"))
        assert not nomnom._cache_path().exists()
