"""Curses screens, driven through their pure view and key handlers."""

from __future__ import annotations

import curses
import os
import subprocess
import sys
import time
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
        assert self.text(screen).splitlines()[1:3][0] == " pinned"
        assert self.text(screen).splitlines()[2].startswith(" * ")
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
        assert "1 of 3" in self.text(screen) and "/#work" in self.text(screen)
        assert screen.cursor_at is not None and screen.cursor_at[0] == 0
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
        channel = nomnom.ChannelScreen()
        channel.handle_key(ord("l"))
        assert nomnom._cache_path().exists()  # asked, not done
        channel.handle_key(ord("y"))
        assert not nomnom._cache_path().exists()

    # ----- writing -----

    def test_a_question_mark_can_be_typed_everywhere_text_goes(self, feed_pair):
        screen = nomnom.FeedScreen()
        assert not screen.typing  # so `?` opens help from the list
        screen.handle_key(ord("n"))
        assert screen.typing
        self.keys(screen, "why? how?")
        assert screen.buf == "why? how?"
        screen.handle_key(self.ESC)
        screen.handle_key(ord("/"))
        assert screen.typing
        self.keys(screen, "what?")
        assert screen.query == "what?"

    def test_the_cursor_moves_inside_the_text(self, feed_pair):
        screen = nomnom.FeedScreen()
        screen.handle_key(ord("n"))
        self.keys(screen, "helo world")
        for _ in range(7):
            screen.handle_key(curses.KEY_LEFT)
        screen.handle_key(ord("l"))
        assert screen.buf == "hello world"
        screen.handle_key(self.ENTER)
        assert screen.buf == "hell\no world"
        self.text(screen)
        assert screen.cursor_at == (3, 2)  # title, "new post", then line two
        screen.handle_key(curses.KEY_UP)
        screen.handle_key(curses.KEY_END)
        self.keys(screen, "!")
        assert screen.buf == "hell!\no world"

    def test_leaving_an_edit_with_changes_asks_first(self, feed_pair):
        _, _, alice, _ = feed_pair
        nomnom._feed_post(alice, "original", [])
        screen = nomnom.FeedScreen()
        self.sync(screen)
        screen.handle_key(ord("e"))
        screen.handle_key(self.ESC)
        assert screen.mode == "list"  # nothing changed: no question
        screen.handle_key(ord("e"))
        self.keys(screen, " plus")
        screen.handle_key(self.ESC)
        assert screen.mode == "discard" and "discard your changes?" in self.text(screen)
        screen.handle_key(ord("n"))
        assert screen.mode == "edit" and screen.buf == "original plus"
        screen.handle_key(self.ESC)
        screen.handle_key(ord("y"))
        assert (screen.mode, screen.status) == ("list", "changes discarded")
        self.sync(screen)
        assert [p["text"] for p in screen.visible()] == ["original"]

    # ----- layout -----

    def test_footer_and_rows_fit_any_width(self, feed_pair):
        _, _, alice, _ = feed_pair
        nomnom._feed_post(alice, "a fairly long first line " * 6, [])
        screen = nomnom.FeedScreen(home=True)
        self.sync(screen)
        for w in (40, 60, 80, 100, 140):
            for keys in ("", "\n", "\x1bn", "\x1bd"):
                for c in keys:
                    screen.handle_key(ord(c))
                text = self.text(screen, h=20, w=w)  # asserts every row fits
                assert text.splitlines()[-1].strip()
            screen.handle_key(ord("n"))  # answer the delete question
        assert "?:help" in self.text(screen, w=40).splitlines()[-1]
        assert "b:bundle" in self.text(screen, w=140).splitlines()[-1]

    def test_wide_terminals_get_a_side_pane(self, feed_pair):
        _, _, alice, _ = feed_pair
        nomnom._feed_post(alice, "hello", [])
        nomnom._refresh_channel_roster(nomnom._the_channel())
        screen = nomnom.FeedScreen()
        self.sync(screen)
        screen._take("meta", {"used": 2048, "quota": 1024 * 1024})
        narrow, wide = self.text(screen, w=80), self.text(screen, w=120)
        assert "devices" not in narrow and "connecting" in narrow.splitlines()[0]
        assert "devices (2)" in wide and "alice (you)" in wide and "bob" in wide
        assert "2.0KB of 1.0MB" in wide
        assert "hello" in wide

    def test_pinned_posts_get_their_own_section(self, feed_pair):
        _, _, alice, _ = feed_pair
        for text in ("one", "two"):
            nomnom._feed_post(alice, text, [])
        screen = nomnom.FeedScreen()
        self.sync(screen)
        assert " pinned" not in self.text(screen).splitlines()
        screen.handle_key(ord("p"))
        self.sync(screen)
        lines = self.text(screen).splitlines()
        assert lines[1] == " pinned" and lines[3] == " everything else"

    def test_the_detail_view_lists_files_with_sizes(self, feed_pair, tmp_path):
        _, _, alice, _ = feed_pair
        nomnom._feed_post(alice, "see attached", [("notes.txt", b"x" * 2048)])
        screen = nomnom.FeedScreen()
        self.sync(screen)
        screen.handle_key(self.ENTER)
        text = self.text(screen)
        assert "files (1), s to save:" in text and "notes.txt" in text and "id " in text

    # ----- connection -----

    def test_connection_state_follows_the_sync_thread(self, feed_pair):
        screen = nomnom.FeedScreen()
        assert screen.link == "connecting"
        screen._take("changes", ([], [], 0, False))
        assert screen.link == "live" and screen.status == "up to date"
        screen._take("error", "offline: relay unreachable")
        assert screen.link == "offline" and "offline, retrying" in self.text(screen)
        screen._take("throttled", "too many attempts")
        assert screen.link == "throttled"
        screen._take("fatal", "wrong password")
        assert screen.link == "stopped" and "r to retry" in self.text(screen)
        screen._stop.set()
        screen.handle_key(ord("r"))
        assert screen.link == "connecting" and not screen._stop.is_set()
        assert screen._thread is None  # the next idle tick starts a fresh worker

    def test_actions_run_on_a_thread_under_the_real_driver(self, feed_pair):
        _, _, alice, _ = feed_pair
        nomnom._feed_post(alice, "x", [])
        screen = nomnom.FeedScreen()
        self.sync(screen)
        screen.jobs.threaded = True  # what render() does
        screen.handle_key(ord("p"))
        assert screen.busy == "pinning" and "pinning" in self.text(screen)
        screen.handle_key(ord("p"))  # a second action waits its turn
        assert screen.status == "still pinning"
        deadline = time.time() + 10
        while screen.busy and time.time() < deadline:
            time.sleep(0.02)
            screen.jobs.drain()
        assert (screen.busy, screen.status, screen.error) == ("", "pinned", "")

    # ----- as the home screen -----

    def test_home_leads_to_the_channel_and_the_bundler(self, feed_pair):
        screen = nomnom.FeedScreen(home=True)
        assert screen.handle_key(self.ESC) == nomnom.ScreenAction.CONTINUE  # esc never quits home
        assert isinstance(screen.handle_key(ord("c")), nomnom.ChannelScreen)
        assert screen.handle_key(ord("b")) == nomnom.ScreenAction.BACK
        assert screen.want == "bundle"
        assert nomnom.FeedScreen().handle_key(ord("b")) == nomnom.ScreenAction.CONTINUE

    def test_home_without_a_channel_offers_setup(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        screen = nomnom.FeedScreen(home=True)
        text = self.text(screen)
        assert "no channel yet" in text and "c:set up or join" in text
        assert isinstance(screen.handle_key(ord("c")), nomnom.ChannelScreen)

    def test_coming_back_from_the_channel_screen_picks_up_a_leave(self, feed_pair):
        _, _, alice, _ = feed_pair
        nomnom._feed_post(alice, "x", [])
        screen = nomnom.FeedScreen(home=True)
        self.sync(screen)
        channel = screen.handle_key(ord("c"))
        channel.handle_key(ord("l"))
        channel.handle_key(ord("y"))
        screen.on_resume()
        assert screen.feed is None and screen.posts == {}
        assert "no channel yet" in self.text(screen)


class TestTextBuffer:
    """The cursor-aware input every TUI text field uses."""

    def typed(self, text="", multiline=False, keys=()):
        buf = nomnom.TextBuffer(text, multiline=multiline)
        for k in keys:
            assert buf.key(ord(k) if isinstance(k, str) else k)
        return buf

    def test_insert_and_delete_at_the_cursor(self):
        buf = self.typed("abc", keys=[curses.KEY_LEFT, "X", curses.KEY_BACKSPACE, curses.KEY_DC])
        assert (buf.text, buf.pos) == ("ab", 2)
        buf = self.typed("abc", keys=[curses.KEY_HOME, curses.KEY_BACKSPACE, curses.KEY_LEFT])
        assert (buf.text, buf.pos) == ("abc", 0)

    def test_word_and_line_deletes(self):
        assert self.typed("one two  three ", keys=[23]).text == "one two  "
        assert self.typed("one two", keys=[21]).text == ""
        buf = self.typed("one two", keys=[curses.KEY_HOME, curses.KEY_RIGHT, 11])
        assert buf.text == "o"

    def test_multiline_movement_keeps_the_column(self):
        buf = self.typed("long line\nab\nthird row", multiline=True)
        buf.pos = 7
        buf.key(curses.KEY_DOWN)
        assert buf.pos == len("long line\nab")  # clamped to the short line
        buf.key(curses.KEY_DOWN)
        assert buf.text[buf.pos :] == "ird row"
        buf.key(curses.KEY_UP)
        buf.key(curses.KEY_UP)
        assert buf.pos == 2
        buf.key(curses.KEY_UP)
        assert buf.pos == 0
        buf.key(curses.KEY_END)
        buf.key(10)
        assert buf.text.startswith("long line\n\nab")

    def test_one_line_buffers_leave_enter_and_arrows_to_the_screen(self):
        buf = nomnom.TextBuffer("abc")
        assert not buf.key(10) and not buf.key(curses.KEY_UP) and not buf.key(27)
        assert buf.text == "abc"

    def test_non_ascii_arrives_a_byte_at_a_time(self):
        buf = nomnom.TextBuffer()
        for b in "é✓".encode():
            buf.key(b)
        assert (buf.text, buf.pos) == ("é✓", 2)

    def test_layout_maps_the_cursor_to_one_cell(self):
        buf = nomnom.TextBuffer("abcdefgh\nxy", multiline=True)
        assert buf.layout(4) == (["abcd", "efgh", "", "xy"], 3, 2)
        buf.pos = 4
        assert buf.layout(4)[1:] == (1, 0)
        buf.pos = 8
        assert buf.layout(4)[1:] == (2, 0)
        assert nomnom.TextBuffer("").layout(10) == ([""], 0, 0)

    def test_fit_footer_keeps_whole_hints_in_order(self):
        parts = ["a:one", "b:two", "c:three"]
        assert nomnom._fit_footer(parts, 80) == "a:one  b:two  c:three"
        assert nomnom._fit_footer(parts, 13) == "a:one  b:two"
        assert nomnom._fit_footer(parts, 3) == ""


class TestChannelScreenActions:
    """The channel screen against the mock relay."""

    def text(self, screen, h=24, w=80):
        rows = screen.view(h, w)
        assert len(rows) == h and all(len(t) <= w for t, _ in rows)
        return "\n".join(t for t, _ in rows)

    def test_it_lists_devices_and_j_k_move(self, feed_pair):
        screen = nomnom.ChannelScreen()
        screen.handle_key(ord("r"))
        text = self.text(screen)
        assert (
            "2 device(s)" in text
            and "devices (2)" in text
            and "alice" in text
            and "(this device)" in text
        )
        screen.handle_key(ord("j"))
        assert (screen.mode, screen.sel) == ("view", 1)  # j moves; it no longer joins
        screen.handle_key(ord("j"))
        screen.handle_key(ord("k"))
        assert screen.sel == 0

    def test_leaving_asks_first(self, feed_pair):
        screen = nomnom.ChannelScreen()
        screen.handle_key(ord("l"))
        assert screen.mode == "leave" and "y:leave" in self.text(screen)
        screen.handle_key(ord("n"))
        assert screen.mode == "view" and nomnom._the_channel() is not None
        screen.handle_key(ord("l"))
        screen.handle_key(ord("y"))
        assert nomnom._the_channel() is None and screen.mode == "join"

    def test_rename_reaches_the_roster(self, feed_pair):
        screen = nomnom.ChannelScreen()
        screen.handle_key(ord("n"))
        assert screen.typing
        for _ in range(40):
            screen.handle_key(curses.KEY_BACKSPACE)
        for c in "desk?":
            screen.handle_key(ord(c))
        screen.handle_key(10)
        assert screen.mode == "view" and "desk?" in screen.message
        assert "desk?" in [m["name"] for m in screen.devices]

    def test_remove_another_device_but_not_this_one(self, feed_pair):
        screen = nomnom.ChannelScreen()
        screen.handle_key(ord("r"))
        mine = next(i for i, m in enumerate(screen.devices) if screen._is_me(m))
        screen.sel = mine
        screen.handle_key(ord("x"))
        assert screen.mode == "view" and "press l to leave" in screen.message
        screen.sel = 1 - mine
        screen.handle_key(ord("x"))
        assert screen.mode == "remove" and "remove bob" in self.text(screen)
        screen.handle_key(ord("y"))
        assert [m["name"] for m in screen.devices] == ["alice"]
        assert "removed bob" in screen.message

    def test_the_password_is_masked_and_joining_runs_as_a_job(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        release = []

        def slow_join(password):
            while not release:
                time.sleep(0.01)
            raise nomnom.NomnomAuthError("wrong password, or no such channel")

        monkeypatch.setattr(nomnom, "_join_channel", slow_join)
        screen = nomnom.ChannelScreen()
        screen.jobs.threaded = True
        for c in "s3cret?":
            screen.handle_key(ord(c))
        text = self.text(screen)
        assert "*******" in text and "s3cret" not in text
        screen.handle_key(10)
        assert "joining" in self.text(screen)
        screen.handle_key(ord("x"))  # ignored while the job runs
        assert screen.input.text == ""
        release.append(1)
        deadline = time.time() + 10
        while screen.jobs.busy and time.time() < deadline:
            time.sleep(0.02)
            screen.jobs.drain()
        assert "wrong password" in screen.error and screen.mode == "join"


@pytest.mark.skipif(sys.platform == "win32", reason="needs a pty")
class TestTuiInATerminal:
    """The real curses driver in a pseudo-terminal, against the mock relay:
    write, edit, pin and delete a post with keystrokes alone."""

    def posts(self, feed, tmp_path):
        db = nomnom._cache_open(tmp_path / f"probe-{time.time_ns()}.db")
        try:
            held: dict = {}
            nomnom._feed_sync(feed, db, held, 0)
            return list(held.values())
        finally:
            db.close()

    def until(self, what, check, master, timeout=20.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                os.read(master, 65536)  # keep the pty drained so curses never blocks
            except (BlockingIOError, OSError):
                pass
            got = check()
            if got:
                return got
            time.sleep(0.1)
        pytest.fail(f"timed out waiting for: {what}")

    def test_write_edit_pin_delete(self, feed_pair, tmp_path):
        import fcntl
        import pty
        import struct
        import termios

        _, _, _, bob = feed_pair
        root = Path(__file__).resolve().parent.parent
        single = os.environ.get("NOMNOM_TEST_TARGET") == "single"
        argv = (
            [sys.executable, str(root / "nomnom.py")]
            if single
            else [sys.executable, "-m", "nomnom"]
        )
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        os.set_blocking(master, False)
        env = {**os.environ, "TERM": "xterm", "PYTHONPATH": str(root), "NO_COLOR": "1"}
        proc = subprocess.Popen(
            argv, stdin=slave, stdout=slave, stderr=slave, env=env, cwd=tmp_path, close_fds=True
        )
        os.close(slave)

        def send(keys: bytes, settle: float = 0.6) -> None:
            os.write(master, keys)
            end = time.time() + settle
            while time.time() < end:
                try:
                    os.read(master, 65536)
                except (BlockingIOError, OSError):
                    pass
                time.sleep(0.05)

        try:
            send(b"", settle=1.5)  # let it draw and start syncing
            assert proc.poll() is None, "the TUI exited at once"
            send(b"n")
            send(b"is this on? yes")
            send(b"\x04")
            got = self.until("the post", lambda: self.posts(bob, tmp_path), master)
            assert got[0]["text"] == "is this on? yes"
            send(b"", settle=1.5)  # the TUI's own sync selects the new post
            send(b"e")
            send(b" (edited)")
            send(b"\x04")
            self.until(
                "the edit",
                lambda: [p for p in self.posts(bob, tmp_path) if p["text"].endswith("(edited)")],
                master,
            )
            send(b"", settle=1.5)
            send(b"p")
            self.until(
                "the pin", lambda: [p for p in self.posts(bob, tmp_path) if p["pinned"]], master
            )
            send(b"", settle=1.5)
            send(b"d")
            send(b"y")
            self.until("the delete", lambda: not self.posts(bob, tmp_path), master)
            send(b"q")
            assert proc.wait(timeout=10) == 0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
            os.close(master)
