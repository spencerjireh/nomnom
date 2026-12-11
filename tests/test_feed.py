"""The feed: cache, sync and the feed commands."""

from __future__ import annotations

import io
import json
import sys
from datetime import datetime

import pytest

from ._target import nomnom
from .support import (
    _TEST_FEED_KEY,
    _by,
    _cached,
    _make_feed,
)


class TestFeedCache:
    @pytest.fixture
    def db(self, tmp_path):
        conn = nomnom._cache_open(tmp_path / "cache.db")
        yield conn
        conn.close()

    def test_starts_empty_and_is_private(self, db, tmp_path):
        assert nomnom._cache_load(db, "feed-a") == ({}, 0)
        assert (tmp_path / "cache.db").stat().st_mode & 0o777 == 0o600

    def test_put_replace_remove_and_channels_stay_apart(self, db):
        att = [{"bid": "b1", "fn": "写真.png", "fs": 3, "ch": "aa" * 32, "mime": "image/png"}]
        nomnom._cache_apply(
            db, "feed-a", put=[_cached("s1"), _cached("s2", att=att, pinned=True)], cursor=2
        )
        nomnom._cache_apply(db, "feed-b", put=[_cached("s1", text="other channel")], cursor=9)
        nomnom._cache_apply(
            db,
            "feed-a",
            put=[_cached("s1", rev=2, text="edited")],
            remove=["s2"],
            cursor=4,
        )
        posts, cursor = nomnom._cache_load(db, "feed-a")
        assert cursor == 4
        assert posts == {"s1": _cached("s1", rev=2, text="edited")}
        posts_b, cursor_b = nomnom._cache_load(db, "feed-b")
        assert (posts_b["s1"]["text"], cursor_b) == ("other channel", 9)

    def test_attachments_and_pin_round_trip(self, db):
        att = [{"bid": "b1", "fn": "写真.png", "fs": 3, "ch": "aa" * 32, "mime": "image/png"}]
        nomnom._cache_apply(db, "f", put=[_cached("s1", att=att, pinned=True, text="多言語 #tag")])
        post = nomnom._cache_load(db, "f")[0]["s1"]
        assert post["att"] == att
        assert post["pinned"] is True
        assert post["text"] == "多言語 #tag"

    def test_cursor_never_moves_backwards(self, db):
        nomnom._cache_apply(db, "f", cursor=10)
        nomnom._cache_apply(db, "f", cursor=3)
        nomnom._cache_apply(db, "f", put=[_cached("s1")])
        assert nomnom._cache_load(db, "f")[1] == 10

    def test_survives_reopen(self, tmp_path):
        path = tmp_path / "c.db"
        first = nomnom._cache_open(path)
        nomnom._cache_apply(first, "f", put=[_cached("s1")], cursor=5)
        first.close()
        second = nomnom._cache_open(path)
        assert nomnom._cache_load(second, "f") == ({"s1": _cached("s1")}, 5)
        second.close()

    def test_a_cache_from_another_schema_version_is_emptied(self, tmp_path):
        path = tmp_path / "c.db"
        db = nomnom._cache_open(path)
        nomnom._cache_apply(db, "f", put=[_cached("s1")], cursor=5)
        db.execute("PRAGMA user_version = 99")
        db.commit()
        db.close()
        db = nomnom._cache_open(path)
        assert nomnom._cache_load(db, "f") == ({}, 0)
        db.close()

    def test_a_failed_step_changes_nothing(self, db):
        nomnom._cache_apply(db, "f", put=[_cached("s1")], cursor=1)
        with pytest.raises(KeyError):
            nomnom._cache_apply(
                db, "f", put=[_cached("s2"), {"sid": "broken"}], remove=["s1"], cursor=9
            )
        assert nomnom._cache_load(db, "f") == ({"s1": _cached("s1")}, 1)

    def test_drop_removes_the_file(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        nomnom._cache_open().close()
        assert nomnom._cache_path().exists()
        nomnom._cache_drop()
        assert not nomnom._cache_path().exists()
        nomnom._cache_drop()  # already gone is fine

    def test_joining_a_different_channel_drops_the_cache(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        relay = {"url": "https://relay.example.com"}
        kw = dict(member_id="m", joined_at=1, members=[])
        nomnom._store_channel(relay, "feed-one", b"\x01" * 32, b"\x02" * 32, **kw)
        db = nomnom._cache_open()
        nomnom._cache_apply(db, "feed-one", put=[_cached("s1")], cursor=3)
        db.close()
        # Re-joining the same channel keeps what is cached.
        nomnom._store_channel(relay, "feed-one", b"\x01" * 32, b"\x02" * 32, **kw)
        assert nomnom._cache_path().exists()
        nomnom._store_channel(relay, "feed-two", b"\x03" * 32, b"\x04" * 32, **kw)
        assert not nomnom._cache_path().exists()


class TestFeedSync:
    """A second device follows the first through the change cursor, against
    the mock relay over real HTTP."""

    @pytest.fixture
    def bob_db(self, tmp_path):
        conn = nomnom._cache_open(tmp_path / "bob.db")
        yield conn
        conn.close()

    def _sync(self, bob, db, posts, cursor):
        return nomnom._feed_sync(bob, db, posts, cursor)

    def test_post_edit_pin_delete_all_arrive(self, feed_pair, bob_db, monkeypatch):
        cfg, key, alice, bob = feed_pair
        s1, _ = nomnom._feed_post(alice, "first draft #work", [("a.txt", b"alpha")])
        s2, _ = nomnom._feed_post(alice, "second", [])
        posts: dict = {}
        cursor, complete = self._sync(bob, bob_db, posts, 0)
        assert complete
        assert set(posts) == {s1, s2}
        assert posts[s1]["text"] == "first draft #work"
        assert posts[s1]["sender"] == "alice"
        assert [(a["fn"], a["fs"]) for a in posts[s1]["att"]] == [("a.txt", 5)]
        assert (posts[s1]["rev"], posts[s1]["pinned"], posts[s1]["ea"]) == (1, False, 0)

        # Edit: the new revision replaces the old, posted-at is unchanged.
        nomnom._feed_edit(alice, posts[s1], "final #work")
        cursor, _ = self._sync(bob, bob_db, posts, cursor)
        assert (posts[s1]["text"], posts[s1]["rev"]) == ("final #work", 2)
        assert posts[s1]["ea"] >= posts[s1]["pa"] > 0
        assert posts[s1]["att"][0]["fn"] == "a.txt"

        # Pin: same revision, so nothing is downloaded.
        fetched = []
        real = nomnom._fetch_post
        monkeypatch.setattr(nomnom, "_fetch_post", lambda **kw: fetched.append(kw) or real(**kw))
        nomnom._feed_set_pinned(alice, posts[s1], True)
        cursor, _ = self._sync(bob, bob_db, posts, cursor)
        assert posts[s1]["pinned"] is True and fetched == []
        nomnom._feed_set_pinned(alice, posts[s1], False)
        cursor, _ = self._sync(bob, bob_db, posts, cursor)
        assert posts[s1]["pinned"] is False and fetched == []

        # Delete: gone here too, and from the cache on disk.
        nomnom._feed_delete(alice, posts[s2])
        cursor, _ = self._sync(bob, bob_db, posts, cursor)
        assert set(posts) == {s1}
        on_disk, disk_cursor = nomnom._cache_load(bob_db, bob.feed_id)
        assert on_disk == posts and disk_cursor == cursor

        # Nothing new: nothing changes.
        assert self._sync(bob, bob_db, posts, cursor) == (cursor, True)

    def test_a_post_created_and_deleted_between_syncs_never_appears(self, feed_pair, bob_db):
        _, _, alice, bob = feed_pair
        s1, _ = nomnom._feed_post(alice, "blink", [])
        nomnom._feed_delete(alice, {"sid": s1})
        posts: dict = {}
        _, complete = self._sync(bob, bob_db, posts, 0)
        assert complete and posts == {}

    def test_edit_conflict_is_refused(self, feed_pair, bob_db):
        _, _, alice, bob = feed_pair
        s1, _ = nomnom._feed_post(alice, "v1", [])
        posts: dict = {}
        self._sync(bob, bob_db, posts, 0)
        stale = dict(posts[s1])
        nomnom._feed_edit(alice, posts[s1], "v2")
        with pytest.raises(nomnom.NomnomError, match="changed on another device"):
            nomnom._feed_edit(alice, stale, "v2 from a stale copy")

    def test_edit_cannot_empty_a_post_without_files(self, feed_pair):
        _, _, alice, _ = feed_pair
        with pytest.raises(nomnom.NomnomError, match="needs text or a file"):
            nomnom._feed_edit(alice, _cached("s1"), "")

    def test_a_failed_download_stops_the_step_before_that_post(
        self, feed_pair, bob_db, monkeypatch
    ):
        _, _, alice, bob = feed_pair
        s1, _ = nomnom._feed_post(alice, "one", [])
        s2, _ = nomnom._feed_post(alice, "two", [])
        s3, _ = nomnom._feed_post(alice, "three", [])
        real = nomnom._fetch_post
        broken = {s2}

        def flaky(**kw):
            if kw["post_id"] in broken:
                raise nomnom.NomnomTransportError("network down")
            return real(**kw)

        monkeypatch.setattr(nomnom, "_fetch_post", flaky)
        posts: dict = {}
        cursor, complete = self._sync(bob, bob_db, posts, 0)
        # s3 is fine but is not taken ahead of s2: the cursor would pass s2.
        assert not complete and set(posts) == {s1}
        assert cursor == posts[s1]["seq"]

        broken.clear()
        cursor, complete = self._sync(bob, bob_db, posts, cursor)
        assert complete and set(posts) == {s1, s2, s3}

    def test_a_post_that_fails_verification_is_skipped_for_good(
        self, feed_pair, bob_db, monkeypatch
    ):
        _, _, alice, bob = feed_pair
        s1, _ = nomnom._feed_post(alice, "bad", [])
        s2, _ = nomnom._feed_post(alice, "good", [])
        real = nomnom._fetch_post

        def tampered(**kw):
            if kw["post_id"] == s1:
                raise nomnom.NomnomError("feed post rejected: authentication failed")
            return real(**kw)

        monkeypatch.setattr(nomnom, "_fetch_post", tampered)
        posts: dict = {}
        cursor, complete = self._sync(bob, bob_db, posts, 0)
        assert complete and set(posts) == {s2}
        assert cursor == posts[s2]["seq"]

    def test_a_post_signed_by_the_wrong_key_for_its_member_is_dropped(self, feed_pair, bob_db):
        _, _, alice, bob = feed_pair
        # The roster says bob's key is 11.., but this post claims to be bob's
        # and is signed with this machine's key.
        nomnom._feed_post(bob, "i am bob, honest", [])
        good, _ = nomnom._feed_post(alice, "real", [])
        posts: dict = {}
        self._sync(bob, bob_db, posts, 0)
        assert set(posts) == {good}

    def test_auth_failure_is_not_swallowed(self, feed_pair, bob_db):
        _, _, _, bob = feed_pair
        bob.auth_key = "00" * 32
        with pytest.raises(nomnom.NomnomAuthError):
            self._sync(bob, bob_db, {}, 0)

    def test_sync_rows_ignores_rows_at_or_below_the_cursor(self, feed_pair, monkeypatch):
        cfg, key, alice, bob = feed_pair
        monkeypatch.setattr(nomnom, "_fetch_post", lambda **kw: pytest.fail("fetched"))
        held = {"s1": _cached("s1", rev=2, seq=5)}
        rows = [
            {"seq": 4, "post_id": "old", "rev": 1, "pinned": 0, "deleted": 0},
            {"seq": 5, "post_id": "s1", "rev": 2, "pinned": 0, "deleted": 0},
            {"seq": 6, "post_id": "s1", "rev": 2, "pinned": 1, "deleted": 0},
        ]
        put, remove, cursor, complete = nomnom._sync_rows(
            bob,
            cfg,
            key,
            _TEST_FEED_KEY,
            rows,
            5,
            held,
        )
        assert (remove, cursor, complete) == ([], 6, True)
        assert put == [_cached("s1", rev=2, seq=6, pinned=True)]

    def test_save_attachments_writes_verified_files_without_overwriting(
        self, feed_pair, bob_db, tmp_path
    ):
        _, _, alice, bob = feed_pair
        s1, _ = nomnom._feed_post(alice, "", [("a.txt", b"alpha"), ("b.bin", b"\x00\x01")])
        posts: dict = {}
        self._sync(bob, bob_db, posts, 0)
        out = tmp_path / "out"
        out.mkdir()
        (out / "a.txt").write_bytes(b"already here")
        saved = nomnom._feed_save_attachments(bob, posts[s1], out)
        assert (out / "a.txt").read_bytes() == b"already here"
        assert sorted(p.read_bytes() for p in saved) == [b"\x00\x01", b"alpha"]
        assert len({p.name for p in saved}) == 2 and "a.txt" not in {p.name for p in saved}

        nomnom._feed_delete(alice, posts[s1])
        with pytest.raises(nomnom.NomnomError):
            nomnom._feed_save_attachments(bob, posts[s1], out)


class TestFeedViewHelpers:
    def test_sorted_puts_pinned_first_then_newest(self):
        posts = [
            _cached("old", pa=10),
            _cached("new", pa=30),
            _cached("pinned-old", pa=5, pinned=True),
            _cached("mid", pa=20, seq=99),
            _cached("pinned-new", pa=6, pinned=True),
        ]
        assert [p["sid"] for p in nomnom._feed_sorted(posts)] == [
            "pinned-new",
            "pinned-old",
            "new",
            "mid",
            "old",
        ]

    def test_filter_needs_every_word(self):
        p = _cached(
            "s",
            text="Dentist on Tuesday #health/teeth and #Todo",
            sender="macmini",
            att=[{"bid": "b", "fn": "Invoice-March.pdf", "fs": 1, "ch": "aa" * 32, "mime": ""}],
        )

        def hit(q):
            return nomnom._feed_filter([p], q) == [p]

        assert hit("") and hit("   ")
        assert hit("tuesday DENTIST") and not hit("dentist friday")
        assert hit("invoice") and hit("macmini")
        # `#` is an ordinary character: these are plain substring matches.
        assert hit("#todo") and hit("#heal") and not hit("#work")

    def test_summary_is_the_first_line_or_the_file_names(self):
        att = [
            {"bid": "b", "fn": "a.txt", "fs": 1, "ch": "", "mime": ""},
            {"bid": "c", "fn": "b.png", "fs": 1, "ch": "", "mime": ""},
        ]
        assert nomnom._post_summary(_cached("s", text="\n\n  hello there  \nmore")) == "hello there"
        assert nomnom._post_summary(_cached("s", text="note", att=att)) == "note  [2 files]"
        assert nomnom._post_summary(_cached("s", text="note", att=att[:1])) == "note  [1 file]"
        assert nomnom._post_summary(_cached("s", text="", att=att)) == "a.txt, b.png"
        assert nomnom._post_summary(_cached("s", text="")) == "(empty)"

    def test_when_shows_the_year_only_for_other_years(self):
        now = datetime(2026, 12, 10, 12, 0).timestamp()
        assert nomnom._fmt_when(int(datetime(2026, 3, 4, 9, 5).timestamp()), now) == "03-04 09:05"
        assert (
            nomnom._fmt_when(int(datetime(2025, 3, 4, 9, 5).timestamp()), now) == "2025-03-04 09:05"
        )

    def test_post_lines(self):
        feed = _make_feed()
        now = datetime(2026, 12, 10, 12, 0).timestamp()
        post = _cached(
            "s",
            pa=int(datetime(2026, 12, 9, 8, 30).timestamp()),
            ea=5,
            pinned=True,
            smid=feed.member_id,
            text="line one\nline two",
            att=[{"bid": "b", "fn": "a.txt", "fs": 2048, "ch": "", "mime": ""}],
        )
        lines = nomnom._post_lines(post, feed, now=now)
        assert lines[0] == "s  12-09 08:30  you  (edited)  [pinned]"
        assert lines[1:3] == ["  line one", "  line two"]
        assert lines[3].startswith("  + a.txt (")
        other = nomnom._post_lines(_cached("s", pa=post["pa"]), feed, now=now)
        assert other[0] == "s  12-09 08:30  bob"

    @pytest.mark.parametrize("text", ["é", "日本", "🙂", "a"])
    def test_utf8_key_assembles_characters_from_bytes(self, text):
        pending, out = b"", ""
        for b in text.encode():
            pending, piece = nomnom._utf8_key(pending, b)
            out += piece
        assert (pending, out) == (b"", text)

    def test_utf8_key_drops_bytes_that_are_not_utf8(self):
        assert nomnom._utf8_key(b"", 0xFF) == (b"", "")
        assert nomnom._utf8_key(b"\xc3", 0x41) == (b"", "")


class TestCmdFeedAndPost:
    def _post(self, monkeypatch, *argv, stdin=None, tty=True):
        if stdin is not None:
            monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
        else:
            monkeypatch.setattr(sys.stdin, "isatty", lambda: tty, raising=False)
        return nomnom._dispatch_subcommand(["post", *argv])

    def _feed(self, *argv):
        return nomnom._dispatch_subcommand(["feed", *argv])

    def test_post_then_feed_round_trip(self, feed_pair, monkeypatch, capsys, tmp_path):
        f = tmp_path / "list.txt"
        f.write_bytes(b"milk")
        assert self._post(monkeypatch, "buy", "milk", "#errands", "-a", str(f)) == 0
        assert "to your channel (1 other device(s))" in capsys.readouterr().err
        assert self._post(monkeypatch, stdin="from a pipe\nsecond line\n") == 0
        capsys.readouterr()

        assert self._feed() == 0
        out = capsys.readouterr().out
        assert "  buy milk #errands" in out and "  + list.txt (4B)" in out
        assert "  from a pipe\n  second line" in out
        assert out.count("  you") == 2
        # Newest first.
        assert out.index("from a pipe") < out.index("buy milk")

    def test_feed_filters_limits_and_reads_offline(self, feed_pair, monkeypatch, capsys):
        _, _, alice, _ = feed_pair
        for i in range(3):
            nomnom._feed_post(alice, f"note {i} #n{i}", [])
        assert self._feed("-n", "2") == 0
        cap = capsys.readouterr()
        assert cap.out.count("note ") == 2 and "1 older not shown" in cap.err
        assert self._feed("#n1") == 0
        assert capsys.readouterr().out.count("note ") == 1
        assert self._feed("nothing-like-this") == 0
        cap = capsys.readouterr()
        assert cap.out == "" and "no posts match" in cap.err

        # With the relay unreachable the cached feed still prints.
        monkeypatch.setattr(
            nomnom,
            "_relay_list_posts",
            lambda *a, **k: (_ for _ in ()).throw(nomnom.NomnomError("relay down")),
        )
        assert self._feed("--all") == 0
        cap = capsys.readouterr()
        assert cap.out.count("note ") == 3 and "as last synced" in cap.err
        monkeypatch.setattr(nomnom, "_relay_list_posts", lambda *a, **k: pytest.fail("contacted"))
        monkeypatch.setattr(nomnom, "_relay_list_members", lambda *a, **k: pytest.fail("contacted"))
        assert self._feed("--offline") == 0
        assert capsys.readouterr().out.count("note ") == 3

    def test_empty_feed_says_how_to_start(self, feed_pair, capsys):
        assert self._feed() == 0
        assert "no posts yet" in capsys.readouterr().err

    def test_post_refuses_nothing_and_missing_files(self, feed_pair, monkeypatch, capsys):
        assert self._post(monkeypatch) == 1
        assert "nothing to post" in capsys.readouterr().err
        assert self._post(monkeypatch, "hi", "-a", "/no/such/file") == 1
        assert "not a file" in capsys.readouterr().err
        assert self._post(monkeypatch, stdin="   \n") == 1

    def test_both_need_a_channel(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        # 3 is the "not joined" exit code, so scripts can tell it apart.
        assert self._feed() == 3
        assert self._post(monkeypatch, "hi") == 3
        assert nomnom._dispatch_subcommand(["export", str(tmp_path / "out")]) == 3
        assert capsys.readouterr().err.count("no channel yet") == 3

    def test_are_subcommands(self):
        assert "feed" in nomnom.SUBCOMMANDS and "post" in nomnom.SUBCOMMANDS


class TestFeedVerbs:
    """edit / pin / unpin / delete / save / export / --json / --watch, driven
    through the dispatcher against the mock relay."""

    def run(self, *argv):
        return nomnom._dispatch_subcommand(list(argv))

    def posts(self, capsys):
        capsys.readouterr()
        assert self.run("feed", "--json") == 0
        return json.loads(capsys.readouterr().out)

    def short(self, feed, text, files=()):
        post_id, _ = nomnom._feed_post(feed, text, list(files))
        return nomnom._short_id(post_id)

    def test_retired_send_and_receive_point_at_the_feed(self, monkeypatch, capsys):
        for verb, want in (("send", "post -a"), ("receive", "feed --watch")):
            monkeypatch.setattr(sys, "argv", ["nomnom", verb])
            assert nomnom.main() == 2
            assert want in capsys.readouterr().err
        assert "send" not in nomnom.SUBCOMMANDS and "receive" not in nomnom.SUBCOMMANDS

    def test_feed_prints_ids_and_json(self, feed_pair, capsys):
        _, _, alice, _ = feed_pair
        sid = self.short(alice, "hello there", [("a.txt", b"abc")])
        assert self.run("feed") == 0
        assert capsys.readouterr().out.startswith(f"{sid}  ")
        (rec,) = self.posts(capsys)
        assert rec["id"].lstrip("-").startswith(sid) and rec["mine"] is True
        assert rec["text"] == "hello there" and rec["pinned"] is False and rec["edited"] is None
        assert rec["attachments"] == [{"name": "a.txt", "size": 3, "type": "text/plain"}]
        assert rec["created"][10] == "T"

    def test_find_post_needs_one_unambiguous_match(self):
        posts = [{"sid": "abcdef1"}, {"sid": "abcdzz2"}, {"sid": "-dash99"}]
        assert nomnom._find_post(posts, "abcde")["sid"] == "abcdef1"
        assert nomnom._find_post(posts, "dash")["sid"] == "-dash99"
        assert nomnom._short_id("-dash99") == "dash99"
        for ref, why in (("abc", "at least 4"), ("abcd", "2 posts"), ("zzzz", "no post")):
            with pytest.raises(nomnom.NomnomError, match=why):
                nomnom._find_post(posts, ref)

    def test_edit_from_arguments_stdin_and_editor(self, feed_pair, monkeypatch, capsys, tmp_path):
        _, _, alice, _ = feed_pair
        sid = self.short(alice, "first", [("a.txt", b"abc")])
        monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
        assert self.run("edit", sid, "second", "version") == 0
        (rec,) = self.posts(capsys)
        assert rec["text"] == "second version" and rec["edited"] and rec["attachments"]

        monkeypatch.setattr(sys, "stdin", io.StringIO("third\nline\n"))
        assert self.run("edit", sid, "-") == 0
        assert self.posts(capsys)[0]["text"] == "third\nline"

        # No text and a terminal: $EDITOR gets the current text to change.
        script = tmp_path / "ed.sh"
        script.write_text('#!/bin/sh\nprintf "from the editor" > "$1"\n')
        script.chmod(0o755)
        monkeypatch.setenv("EDITOR", str(script))
        monkeypatch.delenv("VISUAL", raising=False)
        tty = io.StringIO("")
        tty.isatty = lambda: True
        monkeypatch.setattr(sys, "stdin", tty)
        assert self.run("edit", sid) == 0
        assert self.posts(capsys)[0]["text"] == "from the editor"
        assert self.run("edit", sid, "from the editor") == 0
        assert "no changes" in capsys.readouterr().err

    def test_pin_unpin_and_delete(self, feed_pair, monkeypatch, capsys):
        _, _, alice, _ = feed_pair
        keep = self.short(alice, "keep me")
        gone = self.short(alice, "delete me")
        assert self.run("pin", keep) == 0
        assert self.run("pin", keep) == 0
        assert "already pinned" in capsys.readouterr().err
        assert [r["pinned"] for r in self.posts(capsys)] == [True, False]
        assert self.run("unpin", keep) == 0
        assert not any(r["pinned"] for r in self.posts(capsys))

        # Deleting asks first; a script must say -y.
        monkeypatch.setattr(sys, "stdin", io.StringIO(""))
        assert self.run("delete", gone) == 1
        assert "pass -y" in capsys.readouterr().err
        tty = io.StringIO("n\n")
        tty.isatty = lambda: True
        monkeypatch.setattr(sys, "stdin", tty)
        assert self.run("delete", gone) == 1
        assert len(self.posts(capsys)) == 2
        assert self.run("delete", gone, "-y") == 0
        assert [r["text"] for r in self.posts(capsys)] == ["keep me"]
        assert self.run("delete", gone, "-y") == 1
        assert "no post has an id" in capsys.readouterr().err

    def test_changing_a_post_needs_the_relay(self, feed_pair, mock_relay, capsys):
        _, _, alice, _ = feed_pair
        sid = self.short(alice, "note")
        assert self.run("feed") == 0
        mock_relay.stop()
        capsys.readouterr()
        assert self.run("pin", sid) == nomnom.NomnomTransportError.exit_code
        assert "could not reach the relay" in capsys.readouterr().err
        # Reading still works from the cache, with a warning.
        assert self.run("feed") == 0
        got = capsys.readouterr()
        assert "note" in got.out and "as last synced" in got.err

    def test_save_writes_files_without_overwriting(self, feed_pair, capsys, tmp_path):
        _, _, alice, _ = feed_pair
        sid = self.short(alice, "", [("a.txt", b"abc"), ("b.bin", b"\x00\x01")])
        bare = self.short(alice, "no files")
        out = tmp_path / "dl"
        out.mkdir()
        assert self.run("save", sid, str(out)) == 0
        assert capsys.readouterr().out.splitlines() == [str(out / "a.txt"), str(out / "b.bin")]
        assert self.run("save", sid, str(out)) == 0
        assert sorted(p.name for p in out.iterdir()) == ["a-1.txt", "a.txt", "b-1.bin", "b.bin"]
        assert (out / "a-1.txt").read_bytes() == b"abc"
        assert self.run("save", bare, str(out)) == 1
        assert self.run("save", sid, str(tmp_path / "missing")) == 1

    def test_export_writes_markdown_and_files_and_can_be_repeated(
        self, feed_pair, capsys, tmp_path
    ):
        _, _, alice, _ = feed_pair
        a = self.short(alice, "# Title\n\nbody text", [("pic.png", b"\x89PNG")])
        b = self.short(alice, "plain note")
        assert self.run("pin", b) == 0
        out = tmp_path / "backup"
        assert self.run("export", str(out)) == 0
        assert "exported 2 post(s) and downloaded 1 file(s)" in capsys.readouterr().err
        files = sorted(p.name for p in (out / "posts").iterdir())
        assert len(files) == 2 and all(f.endswith(".md") for f in files)
        doc = next(p for p in (out / "posts").iterdir() if a in p.name).read_text()
        head, body = doc.split("---\n\n", 1)
        assert head.startswith("---\nid: ") and 'author: "alice"' in head
        assert f'  - "attachments/{a}/pic.png"' in head and "pinned" not in head
        assert body == "# Title\n\nbody text\n"
        assert (out / "attachments" / a / "pic.png").read_bytes() == b"\x89PNG"
        pinned = next(p for p in (out / "posts").iterdir() if b in p.name).read_text()
        assert "pinned: true" in pinned

        # Again: nothing is downloaded twice, and an edit replaces the file.
        assert self.run("edit", a, "changed") == 0
        capsys.readouterr()
        assert self.run("export", str(out)) == 0
        assert "downloaded 0 file(s)" in capsys.readouterr().err
        assert len(list((out / "posts").iterdir())) == 2
        assert "changed" in next(p for p in (out / "posts").iterdir() if a in p.name).read_text()

    def test_watch_prints_changes_saves_files_and_survives_a_blip(
        self, feed_pair, monkeypatch, capsys, tmp_path
    ):
        cfg, key, alice, bob = feed_pair
        # Let "bob" sign with this machine's identity so his posts verify.
        ident = nomnom._load_identity()
        nomnom._relay_put_member(
            cfg,
            bob.feed_id,
            key,
            bob.member_id,
            {"member_id": bob.member_id, "identity_pubkey": ident["sig_pub"], "name": "bob"},
        )
        old = self.short(alice, "already here")
        inbox = tmp_path / "inbox"
        inbox.mkdir()
        real_sync = nomnom._feed_sync
        steps = []

        def scripted(feed, db, posts, cursor, *, wait_ms=0):
            steps.append(wait_ms)
            if len(steps) == 2:  # first long-poll: a post from the other device
                nomnom._feed_post(bob, "from bob", [("b.txt", b"bee")])
            elif len(steps) == 3:
                raise nomnom.NomnomTransportError("could not reach the relay: down")
            elif len(steps) == 4:
                nomnom._feed_delete(alice, _by(posts, old))
            elif len(steps) == 5:
                raise KeyboardInterrupt
            return real_sync(feed, db, posts, cursor)

        monkeypatch.setattr(nomnom, "_feed_sync", scripted)
        monkeypatch.setattr(nomnom.time, "sleep", lambda _s: None)
        assert self.run("feed", "--watch", "--save-to", str(inbox)) == 130
        got = capsys.readouterr()
        assert steps[0] == 0 and steps[1] == nomnom._RELAY_DEFAULT_WAIT_MS
        assert "already here" in got.out and "from bob" in got.out
        assert f"{old}  deleted" in got.out
        assert "will keep retrying" in got.err and "reconnected" in got.err
        assert (inbox / "b.txt").read_bytes() == b"bee"

    def test_save_to_needs_watch(self, feed_pair, capsys, tmp_path):
        assert self.run("feed", "--save-to", str(tmp_path)) == 1
        assert "--save-to goes with --watch" in capsys.readouterr().err
