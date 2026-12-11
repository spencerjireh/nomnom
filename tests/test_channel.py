"""Channel setup and device management: init, join, channel, reset, config files, help."""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
import time
from pathlib import Path

import pytest

from ._target import nomnom
from .support import (
    _FEED_KW,
    _TEST_FEED_KEY,
    _make_feed,
)


class TestNomnomError:
    def test_require_git_repo_raises_on_non_repo(self, tmp_path):
        # tmp_path is not a git repo.
        with pytest.raises(nomnom.NomnomError):
            nomnom._require_git_repo(tmp_path)

    def test_require_gh_raises_when_missing(self, monkeypatch):
        monkeypatch.setattr(nomnom.shutil, "which", lambda _x: None)
        with pytest.raises(nomnom.NomnomError):
            nomnom._require_gh()


class TestAtomicWrite:
    """`_atomic_write_text` survives a crash mid-write."""

    def test_partial_write_does_not_clobber_existing(self, tmp_path, monkeypatch):
        target = tmp_path / "stored.json"
        target.write_text('{"version":2,"peers":{"old":{"ik_pub":"ab"}}}')

        # Make the inner write raise after open but before rename.

        def boom_fdopen(fd, *args, **kwargs):
            # Close the descriptor to avoid leaks, then explode.
            os.close(fd)
            raise OSError("disk full")

        monkeypatch.setattr(os, "fdopen", boom_fdopen)
        with pytest.raises(OSError, match="disk full"):
            nomnom._atomic_write_text(target, '{"version":2,"peers":{}}')
        # Original file is untouched.
        assert "old" in target.read_text()

    def test_completed_write_replaces_atomically(self, tmp_path):
        target = tmp_path / "stored.json"
        target.write_text('{"version":2,"peers":{}}')
        nomnom._atomic_write_text(target, '{"version":2,"peers":{"new":1}}')
        assert "new" in target.read_text()


class TestRetiredVerbs:
    """`nomnom pair` and friends print a helpful migration message."""

    def test_pair_is_retired(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["nomnom", "pair"])
        rc = nomnom.main()
        assert rc == 2
        err = capsys.readouterr().err
        assert "pair" in err.lower()
        assert "init" in err.lower()
        assert "join" in err.lower()

    def test_encrypt_is_retired(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["nomnom", "encrypt"])
        rc = nomnom.main()
        assert rc == 2
        assert "post -a" in capsys.readouterr().err.lower()

    def test_decrypt_is_retired(self, monkeypatch, capsys):
        monkeypatch.setattr(sys, "argv", ["nomnom", "decrypt"])
        rc = nomnom.main()
        assert rc == 2
        assert "feed --watch" in capsys.readouterr().err.lower()

    def test_pair_not_in_subcommands(self):
        assert "pair" not in nomnom.SUBCOMMANDS
        # The multi-feed verbs were retired for the single-channel model.
        assert "open" not in nomnom.SUBCOMMANDS
        assert "feeds" not in nomnom.SUBCOMMANDS
        assert "init" in nomnom.SUBCOMMANDS
        assert "channel" in nomnom.SUBCOMMANDS
        assert "join" in nomnom.SUBCOMMANDS

    def test_open_and_feeds_are_retired(self, monkeypatch, capsys):
        for verb in ("open", "feeds"):
            monkeypatch.setattr(sys, "argv", ["nomnom", verb])
            assert nomnom.main() == 2
            assert "retired" in capsys.readouterr().err.lower()


class TestV2MigrationNotice:
    def test_notice_fires_for_legacy_pin_and_no_feeds(
        self,
        tmp_path,
        monkeypatch,
        capsys,
    ):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        nomnom._save_known_peers(
            {
                "dev_legacy": {
                    "name": "alice-legacy",
                    "ik_pub": "aa" * 32,
                    "first_seen": 0,
                },
            }
        )
        nomnom._maybe_print_v2_migration_notice()
        err = capsys.readouterr().err
        assert "pair is retired" in err
        assert "legacy pin" in err

    def test_no_notice_when_feeds_exist(
        self,
        tmp_path,
        monkeypatch,
        capsys,
    ):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        nomnom._save_known_peers(
            {
                "dev_legacy": {
                    "name": "alice-legacy",
                    "ik_pub": "aa" * 32,
                    "first_seen": 0,
                },
            }
        )
        cfg = nomnom._empty_feeds_config()
        nomnom._add_or_replace_feed(cfg, _make_feed(name="home"))
        nomnom._save_feeds_config(cfg)
        nomnom._maybe_print_v2_migration_notice()
        assert capsys.readouterr().err == ""

    def test_no_notice_for_v2_pin(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        nomnom._save_feed_pin("aa" * 32, "alice")
        nomnom._maybe_print_v2_migration_notice()
        # Only sig_pub-bearing records exist → no legacy notice.
        assert capsys.readouterr().err == ""


class TestDevicePins:
    """A channel is one person's devices: new ones are pinned with no prompt."""

    @pytest.fixture(autouse=True)
    def no_prompt(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        monkeypatch.setattr(
            "builtins.input",
            lambda *a, **k: pytest.fail("a trust prompt fired"),
        )

    def test_new_device_is_pinned_silently(self):
        card = {"member_id": "m1", "identity_pubkey": "aa" * 32, "name": "alice"}
        assert nomnom._pin_feed_member(card) is True
        assert nomnom._find_pinned_sig("aa" * 32) is not None

    def test_pinning_twice_keeps_one_record(self):
        card = {"member_id": "m1", "identity_pubkey": "aa" * 32, "name": "alice"}
        nomnom._pin_feed_member(card)
        nomnom._pin_feed_member(dict(card, member_id="m2"))
        assert len(nomnom._load_known_peers()) == 1

    def test_card_without_identity_is_not_pinned(self):
        assert nomnom._pin_feed_member({"member_id": "m1", "name": "x"}) is False
        assert nomnom._load_known_peers() == {}

    def test_refresh_roster_pins_others_not_self(self, monkeypatch):
        feed = _make_feed()
        roster = [
            {"member_id": feed.member_id, "identity_pubkey": "aa" * 32, "name": "me"},
            {"member_id": "b" * 32, "identity_pubkey": "bb" * 32, "name": "phone"},
        ]
        monkeypatch.setattr(
            nomnom,
            "_relay_list_members",
            lambda *a, **k: {"members": roster},
        )
        relay, auth_key, _ = nomnom._feed_ctx(feed)
        assert nomnom._refresh_roster(feed, relay, auth_key) == roster
        assert feed.members_cache == roster
        assert nomnom._find_pinned_sig("bb" * 32) is not None
        assert nomnom._find_pinned_sig("aa" * 32) is None

    def test_peers_list_shows_fingerprint_of_pinned_device(self, capsys):
        nomnom._save_feed_pin("bb" * 32, "phone")
        assert nomnom._cmd_peers_list(argparse.Namespace()) == 0
        out = capsys.readouterr()
        assert nomnom._ik_fingerprint("bb" * 32) in out.out + out.err


class TestCmdReset:
    """`nomnom reset` wipes ~/.config/nomnom/ after y/N, refuses on non-tty."""

    @staticmethod
    def _seed(tmp_path) -> Path:
        d = tmp_path / "nomnom"
        d.mkdir(parents=True)
        (d / "identity.json").write_text('{"device_id":"dev-x"}')
        (d / "known_peers.json").write_text('{"version":2,"peers":{}}')
        (d / "relay.json").write_text('{"url":"https://x","secret":"s"}')
        return d

    def test_wipes_config_dir_on_yes(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        seeded = self._seed(tmp_path)
        monkeypatch.setattr("sys.stdin.isatty", lambda: True)
        monkeypatch.setattr("builtins.input", lambda *_a, **_k: "y")
        rc = nomnom.cmd_reset(None)
        assert rc == 0
        assert not seeded.exists()

    def test_declines_on_no(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        seeded = self._seed(tmp_path)
        monkeypatch.setattr("sys.stdin.isatty", lambda: True)
        monkeypatch.setattr("builtins.input", lambda *_a, **_k: "n")
        rc = nomnom.cmd_reset(None)
        assert rc == 1
        assert (seeded / "identity.json").exists()

    def test_refuses_non_tty(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        seeded = self._seed(tmp_path)
        monkeypatch.setattr("sys.stdin.isatty", lambda: False)
        rc = nomnom.cmd_reset(None)
        assert rc == 2
        assert "tty" in capsys.readouterr().err.lower()
        assert (seeded / "identity.json").exists()

    def test_no_op_when_dir_missing(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        # No seed — dir doesn't exist.
        monkeypatch.setattr("sys.stdin.isatty", lambda: True)
        # input must NOT be called.
        monkeypatch.setattr(
            "builtins.input",
            lambda *_a, **_k: pytest.fail("input prompted on empty reset"),
        )
        rc = nomnom.cmd_reset(None)
        assert rc == 0
        assert "nothing to reset" in capsys.readouterr().err.lower()

    def test_no_op_when_dir_empty(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        (tmp_path / "nomnom").mkdir(parents=True)
        monkeypatch.setattr("sys.stdin.isatty", lambda: True)
        monkeypatch.setattr(
            "builtins.input",
            lambda *_a, **_k: pytest.fail("input prompted on empty reset"),
        )
        rc = nomnom.cmd_reset(None)
        assert rc == 0
        assert "nothing to reset" in capsys.readouterr().err.lower()


class TestFeedDataclass:
    def test_to_from_dict_roundtrip(self):
        f = _make_feed()
        d = f.to_dict()
        g = nomnom.Feed.from_dict(d)
        assert g == f

    def test_from_dict_rejects_missing_field(self):
        d = _make_feed().to_dict()
        del d["relay_url"]
        with pytest.raises(ValueError, match="missing/invalid"):
            nomnom.Feed.from_dict(d)

    def test_from_dict_rejects_bad_key(self):
        for field in ("auth_key", "feed_key"):
            d = _make_feed().to_dict()
            d[field] = "abcd"
            with pytest.raises(ValueError, match="missing/invalid"):
                nomnom.Feed.from_dict(d)

    def test_feed_ctx_keeps_the_two_keys_apart(self):
        relay, auth_key, feed_key = nomnom._feed_ctx(_make_feed())
        assert relay == {"url": "https://relay.example.com"}
        assert auth_key == bytes.fromhex("11" * 32)
        assert feed_key == _TEST_FEED_KEY

    def test_feed_ctx_carries_private_opt_in(self):
        feed = _make_feed()
        feed.relay_url = "http://localhost:8787"
        feed.allow_private = True
        relay, _, _ = nomnom._feed_ctx(nomnom.Feed.from_dict(feed.to_dict()))
        assert relay == {"url": "http://localhost:8787", "allow_private": True}

    def test_from_dict_rejects_non_dict(self):
        with pytest.raises(ValueError, match="not a JSON object"):
            nomnom.Feed.from_dict("not-a-dict")

    def test_from_dict_ignores_legacy_keys(self):
        d = _make_feed().to_dict()
        d.update(expires_at=2_000_000_000, last_post_ts=12345, last_seq=7, seen_slots=["a"])
        g = nomnom.Feed.from_dict(d)
        assert not hasattr(g, "expires_at") and not hasattr(g, "last_seq")
        assert "seen_slots" not in g.to_dict()


class TestFeedsConfig:
    def test_load_empty_when_no_file(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        cfg = nomnom._load_feeds_config()
        assert cfg["default"] is None
        assert cfg["feeds"] == []

    def test_save_then_load_roundtrip(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        cfg = nomnom._empty_feeds_config()
        nomnom._add_or_replace_feed(cfg, _make_feed())
        nomnom._save_feeds_config(cfg)
        loaded = nomnom._load_feeds_config()
        assert loaded["default"] == "home"
        assert len(loaded["feeds"]) == 1
        assert loaded["feeds"][0].name == "home"
        assert loaded["feeds"][0].feed_id == "k4n2pX9qLm3T"

    def test_first_feed_becomes_default(self):
        cfg = nomnom._empty_feeds_config()
        nomnom._add_or_replace_feed(cfg, _make_feed(name="home"))
        assert cfg["default"] == "home"

    def test_second_feed_does_not_steal_default(self):
        cfg = nomnom._empty_feeds_config()
        nomnom._add_or_replace_feed(cfg, _make_feed(name="home"))
        nomnom._add_or_replace_feed(
            cfg,
            _make_feed(name="work", feed_id="abcDEFghi123"),
        )
        assert cfg["default"] == "home"

    def test_replace_existing_by_name(self):
        cfg = nomnom._empty_feeds_config()
        nomnom._add_or_replace_feed(cfg, _make_feed(name="home"))
        replacement = _make_feed(name="home", feed_id="zzzz0000xxxx")
        nomnom._add_or_replace_feed(cfg, replacement)
        assert len(cfg["feeds"]) == 1
        assert cfg["feeds"][0].feed_id == "zzzz0000xxxx"

    def test_load_drops_default_pointing_at_missing_feed(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        path = nomnom._feeds_config_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "version": nomnom._FEEDS_CONFIG_SCHEMA,
                    "default": "nonexistent",
                    "feeds": [_make_feed(name="home").to_dict()],
                }
            )
        )
        cfg = nomnom._load_feeds_config()
        assert cfg["default"] is None

    def test_load_rejects_wrong_schema_version(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        path = nomnom._feeds_config_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"version": 999, "feeds": []}))
        cfg = nomnom._load_feeds_config()
        assert cfg["default"] is None
        assert cfg["feeds"] == []

    def test_load_treats_pre_seq_v1_file_as_no_channel(self, tmp_path, monkeypatch):
        # A v1 feeds.json (timestamp cursor, expires_at) points at a feed the
        # rewritten relay no longer has. It reads as "no channel" so the user
        # is told to init/join rather than seeing "feed not found".
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        path = nomnom._feeds_config_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        old = dict(
            _make_feed(name="channel").to_dict(), expires_at=2_000_000_000, last_post_ts=12345
        )
        path.write_text(json.dumps({"version": 1, "default": "channel", "feeds": [old]}))
        cfg = nomnom._load_feeds_config()
        assert cfg["feeds"] == []
        assert nomnom._the_channel() is None

    def test_load_treats_url_token_v2_file_as_no_channel(self, tmp_path, monkeypatch):
        # A v2 feeds.json holds a URL-token channel the password relay cannot
        # reach. Same treatment: "no channel", so the user is told to join.
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        path = nomnom._feeds_config_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "version": 2,
                    "default": "channel",
                    "feeds": [
                        {
                            "name": "channel",
                            "feed_id": "abc12345",
                            "feed_token": "abc12345",
                            "url": "https://relay.example.com/f/abc12345",
                            "joined_at": 1,
                            "member_id": "a" * 32,
                        }
                    ],
                }
            )
        )
        assert nomnom._the_channel() is None

    def test_load_skips_corrupt_entries(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        path = nomnom._feeds_config_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "version": nomnom._FEEDS_CONFIG_SCHEMA,
                    "default": None,
                    "feeds": [
                        {"name": "broken"},
                        _make_feed(name="ok").to_dict(),
                    ],
                }
            )
        )
        cfg = nomnom._load_feeds_config()
        assert len(cfg["feeds"]) == 1
        assert cfg["feeds"][0].name == "ok"

    def test_find_feed_match(self):
        cfg = nomnom._empty_feeds_config()
        nomnom._add_or_replace_feed(cfg, _make_feed(name="home"))
        f = nomnom._find_feed(cfg, "home")
        assert f is not None
        assert f.name == "home"

    def test_find_feed_miss(self):
        cfg = nomnom._empty_feeds_config()
        nomnom._add_or_replace_feed(cfg, _make_feed(name="home"))
        assert nomnom._find_feed(cfg, "work") is None


class TestCmdInit:
    @pytest.fixture
    def fake_relay_and_identity(self, tmp_path, monkeypatch, fast_kdf):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        monkeypatch.setenv("NOMNOM_PASSWORD", "hunter2hunter2")
        nomnom._save_relay_config(
            "https://relay.example.com",
            "test-secret",
            allow_private=True,
        )
        captured: dict = {}

        def fake_mint(relay, *, feed_id, auth_key, member_card):
            captured.update(
                relay=relay,
                feed_id=feed_id,
                auth_key=auth_key,
                card=member_card,
            )
            return {"feed_id": feed_id, "created_at": 1_700_000_000}

        monkeypatch.setattr(nomnom, "_relay_mint_feed", fake_mint)
        yield captured

    def test_init_creates_permanent_channel(
        self,
        fake_relay_and_identity,
        capsys,
    ):
        rc = nomnom.cmd_init(argparse.Namespace(allow_private=True))
        assert rc == 0
        want_id, want_auth, want_key = nomnom._derive_channel(
            "hunter2hunter2",
            "https://relay.example.com",
        )
        assert fake_relay_and_identity["feed_id"] == want_id
        assert fake_relay_and_identity["auth_key"] == want_auth
        cfg = nomnom._load_feeds_config()
        assert len(cfg["feeds"]) == 1
        feed = cfg["feeds"][0]
        assert feed.name == nomnom._CHANNEL_NAME
        assert feed.feed_id == want_id
        assert feed.relay_url == "https://relay.example.com"
        assert feed.auth_key == want_auth.hex()
        assert feed.feed_key == want_key.hex()
        assert feed.allow_private is True
        assert cfg["default"] == nomnom._CHANNEL_NAME
        assert fake_relay_and_identity["card"]["member_id"] == feed.member_id
        out = capsys.readouterr()
        # Nothing secret is printed, and the hint names the non-default relay.
        assert out.out == ""
        assert "nomnom join --relay https://relay.example.com" in out.err

    def test_password_is_never_written_to_disk(
        self,
        fake_relay_and_identity,
        tmp_path,
    ):
        assert nomnom.cmd_init(argparse.Namespace(allow_private=True)) == 0
        for f in tmp_path.rglob("*"):
            if f.is_file():
                assert b"hunter2hunter2" not in f.read_bytes(), f

    def test_init_reads_password_from_stdin_flag(
        self,
        fake_relay_and_identity,
        monkeypatch,
    ):
        import io

        monkeypatch.delenv("NOMNOM_PASSWORD")
        monkeypatch.setattr("sys.stdin", io.StringIO("from stdin pw\nignored\n"))
        rc = nomnom.cmd_init(
            argparse.Namespace(allow_private=True, password_stdin=True),
        )
        assert rc == 0
        want_id, _, _ = nomnom._derive_channel(
            "from stdin pw",
            "https://relay.example.com",
        )
        assert nomnom._the_channel().feed_id == want_id

    def test_init_prompts_twice_and_rejects_mismatch(
        self,
        fake_relay_and_identity,
        monkeypatch,
    ):
        monkeypatch.delenv("NOMNOM_PASSWORD")
        monkeypatch.setattr("sys.stdin.isatty", lambda: True)
        answers = iter(["first password", "second password"])
        monkeypatch.setattr(nomnom.getpass, "getpass", lambda _p: next(answers))
        with pytest.raises(nomnom.NomnomError, match="did not match"):
            nomnom.cmd_init(argparse.Namespace(allow_private=True))
        assert nomnom._the_channel() is None

    def test_init_rejects_short_password(
        self,
        fake_relay_and_identity,
        monkeypatch,
    ):
        monkeypatch.setenv("NOMNOM_PASSWORD", "short")
        with pytest.raises(nomnom.NomnomError, match="at least 8"):
            nomnom.cmd_init(argparse.Namespace(allow_private=True))
        assert "feed_id" not in fake_relay_and_identity

    def test_init_refuses_when_channel_exists(
        self,
        fake_relay_and_identity,
        capsys,
    ):
        assert nomnom.cmd_init(argparse.Namespace(allow_private=True)) == 0
        rc = nomnom.cmd_init(argparse.Namespace(allow_private=True))
        assert rc == 1
        assert "already exists" in capsys.readouterr().err

    def test_init_aborts_when_no_relay(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        # No relay.json and no TTY → can't prompt, so init bails.
        monkeypatch.setattr("sys.stdin.isatty", lambda: False)
        monkeypatch.setattr("sys.stderr.isatty", lambda: False)
        rc = nomnom.cmd_init(argparse.Namespace(allow_private=False))
        assert rc == 1


class TestCmdJoin:
    @pytest.fixture
    def fake_feed_endpoints(self, tmp_path, monkeypatch, fast_kdf):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        monkeypatch.setenv("NOMNOM_PASSWORD", "hunter2hunter2")
        calls: dict = {"roster": [], "meta": []}

        def fake_meta(relay, feed_id, auth_key):
            calls["meta"].append((relay, feed_id, auth_key))
            return {"created_at": 1_700_000_000, "last_used_at": 1_700_000_000}

        def fake_put_member(relay, feed_id, auth_key, member_id, card):
            calls["roster"].append({**card, "joined_at": int(time.time())})

        def fake_list_members(relay, feed_id, auth_key, *, since_ts=0, wait_ms=0):
            return {"members": list(calls["roster"])}

        monkeypatch.setattr(nomnom, "_relay_get_feed_meta", fake_meta)
        monkeypatch.setattr(nomnom, "_relay_put_member", fake_put_member)
        monkeypatch.setattr(nomnom, "_relay_list_members", fake_list_members)
        return calls

    def test_join_needs_only_the_password(self, fake_feed_endpoints, capsys):
        # No relay.json at all: the built-in default relay is used.
        rc = nomnom.cmd_join(argparse.Namespace())
        assert rc == 0
        want_id, want_auth, want_key = nomnom._derive_channel(
            "hunter2hunter2",
            nomnom._DEFAULT_RELAY_URL,
        )
        cfg = nomnom._load_feeds_config()
        assert len(cfg["feeds"]) == 1
        feed = cfg["feeds"][0]
        assert feed.name == nomnom._CHANNEL_NAME
        assert feed.relay_url == nomnom._DEFAULT_RELAY_URL
        assert (feed.feed_id, feed.auth_key, feed.feed_key) == (
            want_id,
            want_auth.hex(),
            want_key.hex(),
        )
        assert feed.member_id  # was published
        assert cfg["default"] == nomnom._CHANNEL_NAME
        relay, feed_id, auth_key = fake_feed_endpoints["meta"][0]
        assert relay == {"url": nomnom._DEFAULT_RELAY_URL}
        assert (feed_id, auth_key) == (want_id, want_auth)

    def test_join_relay_flag_and_private_opt_in(self, fake_feed_endpoints):
        rc = nomnom.cmd_join(
            argparse.Namespace(
                relay="http://localhost:8787/",
                allow_private=True,
            )
        )
        assert rc == 0
        feed = nomnom._the_channel()
        assert feed.relay_url == "http://localhost:8787"
        assert feed.allow_private is True
        want_id, _, _ = nomnom._derive_channel(
            "hunter2hunter2",
            "http://localhost:8787",
        )
        assert feed.feed_id == want_id

    def test_join_uses_configured_relay(self, fake_feed_endpoints):
        nomnom._save_relay_config(
            "https://relay.example.com",
            "test-secret",
            allow_private=True,
        )
        assert nomnom.cmd_join(argparse.Namespace()) == 0
        assert nomnom._the_channel().relay_url == "https://relay.example.com"

    def test_join_replaces_existing_channel(self, fake_feed_endpoints, monkeypatch):
        nomnom.cmd_join(argparse.Namespace())
        first = nomnom._the_channel().feed_id
        # Re-pairing with a different password replaces the old channel.
        monkeypatch.setenv("NOMNOM_PASSWORD", "another password")
        nomnom.cmd_join(argparse.Namespace())
        cfg = nomnom._load_feeds_config()
        assert len(cfg["feeds"]) == 1
        assert cfg["feeds"][0].feed_id != first

    def test_wrong_password_stores_nothing(
        self,
        fake_feed_endpoints,
        monkeypatch,
        capsys,
    ):
        def no_such_channel(relay, feed_id, auth_key):
            raise nomnom.NomnomAuthError("the relay has no channel for that password.")

        monkeypatch.setattr(nomnom, "_relay_get_feed_meta", no_such_channel)
        # Through the dispatcher: cmd_join lets NomnomError propagate there.
        rc = nomnom._dispatch_subcommand(["join"])
        assert rc == 4  # NomnomAuthError.exit_code
        assert "no channel for that password" in capsys.readouterr().err
        assert nomnom._the_channel() is None
        assert fake_feed_endpoints["roster"] == []  # no member card published

    def test_join_without_password_source_errors(
        self,
        fake_feed_endpoints,
        monkeypatch,
        capsys,
    ):
        monkeypatch.delenv("NOMNOM_PASSWORD")
        monkeypatch.setattr("sys.stdin.isatty", lambda: False)
        rc = nomnom._dispatch_subcommand(["join"])
        assert rc == 1
        assert "--password-stdin" in capsys.readouterr().err

    def test_password_is_not_accepted_as_an_argument(self, capsys):
        with pytest.raises(SystemExit):
            nomnom._dispatch_subcommand(["join", "hunter2hunter2"])


class TestCmdChannel:
    @pytest.fixture
    def channel(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        cfg = nomnom._empty_feeds_config()
        cfg["feeds"] = [_make_feed(name=nomnom._CHANNEL_NAME)]
        cfg["default"] = nomnom._CHANNEL_NAME
        nomnom._save_feeds_config(cfg)
        return tmp_path

    def test_channel_prints_relay_and_devices(self, channel, monkeypatch, capsys):
        monkeypatch.setattr(
            nomnom,
            "_relay_list_members",
            lambda *a, **k: {
                "members": [
                    {"member_id": "m1", "identity_pubkey": "aa" * 32, "name": "laptop"},
                ]
            },
        )
        rc = nomnom.cmd_channel(argparse.Namespace())
        assert rc == 0
        out = capsys.readouterr()
        assert out.out.strip() == "relay: https://relay.example.com"
        assert "laptop" in out.err  # roster on stderr
        # No key material is ever shown.
        for secret in (_FEED_KW["auth_key"], _FEED_KW["feed_key"]):
            assert secret not in out.out + out.err

    def test_channel_errors_without_channel(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        assert nomnom._dispatch_subcommand(["channel"]) == 3
        assert "no channel yet" in capsys.readouterr().err


class TestChannelDevices:
    """rename / remove / leave against the mock relay, and what a re-join does."""

    def run(self, *argv):
        return nomnom._dispatch_subcommand(["channel", *argv])

    def names(self, cfg, feed, key):
        members = nomnom._relay_list_members(cfg, feed.feed_id, key)["members"]
        return sorted(m["name"] for m in members)

    def test_rename_reaches_the_roster(self, feed_pair, capsys):
        cfg, key, alice, _ = feed_pair
        assert self.run("rename", "  kitchen   laptop ") == 0
        assert nomnom._load_identity()["name"] == "kitchen laptop"
        assert self.names(cfg, alice, key) == ["bob", "kitchen laptop"]
        assert self.run("rename") == 1
        assert self.run("rename", "x" * 65) == 1

    def test_remove_another_device_by_name_or_fingerprint(self, feed_pair, monkeypatch, capsys):
        cfg, key, alice, bob = feed_pair
        monkeypatch.setattr(sys, "stdin", io.StringIO(""))
        assert self.run("remove", "bob") == 1  # a script must pass -y
        assert "pass -y" in capsys.readouterr().err
        assert self.run("remove", "nobody", "-y") == 1
        assert self.run("remove", "alice", "-y") == 1
        assert "channel leave" in capsys.readouterr().err
        fp = nomnom._ik_fingerprint("11" * 32)
        assert self.run("remove", fp[:9], "-y") == 0
        assert self.names(cfg, alice, key) == ["alice"]

    def test_leave_takes_the_card_then_forgets_the_channel(self, feed_pair, capsys):
        cfg, key, alice, _ = feed_pair
        nomnom._feed_post(alice, "cached", [])
        assert nomnom._dispatch_subcommand(["feed"]) == 0
        assert nomnom._cache_path().exists()
        assert self.run("leave", "-y") == 0
        assert self.names(cfg, alice, key) == ["bob"]
        assert nomnom._the_channel() is None and not nomnom._cache_path().exists()

    def test_leave_keeps_the_channel_when_the_relay_is_down(self, feed_pair, mock_relay, capsys):
        mock_relay.stop()
        assert self.run("leave", "-y") == nomnom.NomnomTransportError.exit_code
        assert nomnom._the_channel() is not None

    def test_joining_twice_keeps_one_card(self, mock_relay, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "dev"))
        cfg = mock_relay.cfg()
        nomnom._save_relay_config(cfg["url"], cfg["secret"], allow_private=True)
        monkeypatch.setenv("NOMNOM_PASSWORD", "correct horse battery")
        assert nomnom._dispatch_subcommand(["init", "--allow-private"]) == 0
        first = nomnom._the_channel()
        # The channel config is lost; the identity is not.
        nomnom._feeds_config_path().unlink()
        assert nomnom._dispatch_subcommand(["join", "--allow-private"]) == 0
        again = nomnom._the_channel()
        assert again.member_id == first.member_id
        assert len(again.members_cache) == 1


class TestHelpAndVersion:
    def run(self, monkeypatch, *argv):
        monkeypatch.setattr(sys, "argv", ["nomnom", *argv])
        try:
            return nomnom.main()
        except SystemExit as e:
            return e.code

    def test_help_leads_with_the_feed_and_touches_nothing(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "fresh"))
        assert self.run(monkeypatch, "--help") == 0
        out = capsys.readouterr().out
        assert out.index("your feed") < out.index("your channel") < out.index("bundle a repo")
        for verb in ("post", "feed", "edit", "pin", "delete", "save", "export", "join"):
            assert f"\n  {verb} " in out
        assert self.run(monkeypatch, "feed", "--help") == 0
        assert self.run(monkeypatch, "--version") == 0
        assert capsys.readouterr().out.strip().endswith(f"nomnom {nomnom.__version__}")
        assert not (tmp_path / "fresh").exists()

    def test_every_listed_command_exists(self):
        for verb in ("post", "feed", "edit", "pin", "unpin", "delete", "save", "export"):
            assert verb in nomnom.SUBCOMMANDS


class TestConfigSafety:
    def test_config_dir_is_owner_only_even_if_it_was_created_wider(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        (tmp_path / "nomnom").mkdir(mode=0o755)
        (tmp_path / "nomnom").chmod(0o755)
        d = nomnom._nomnom_config_dir()
        assert d.stat().st_mode & 0o777 == 0o700

    def test_unreadable_channel_config_is_kept_aside_not_replaced(
        self, tmp_path, monkeypatch, capsys
    ):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        path = nomnom._feeds_config_path()
        path.write_text("{ not json")
        assert nomnom._the_channel() is None
        kept = [p for p in path.parent.iterdir() if p.name.startswith("feeds.json.corrupt-")]
        assert len(kept) == 1 and kept[0].read_text() == "{ not json"
        assert "kept it as" in capsys.readouterr().err

    def test_unreadable_identity_is_kept_aside(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        ident_path = nomnom._nomnom_config_dir() / "identity.json"
        ident_path.write_text("garbage")
        ident = nomnom._load_identity()
        assert (
            ident["sig_pub"] and json.loads(ident_path.read_text())["sig_pub"] == ident["sig_pub"]
        )
        assert any(p.name.startswith("identity.json.corrupt-") for p in ident_path.parent.iterdir())

    def test_an_old_version_config_is_left_alone(self, tmp_path, monkeypatch, capsys):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        path = nomnom._feeds_config_path()
        path.write_text(json.dumps({"version": 3, "feeds": []}))
        assert nomnom._the_channel() is None
        assert [p.name for p in path.parent.iterdir() if "corrupt" in p.name] == []

    def test_retry_then_success_and_lost_answer(self, monkeypatch):
        calls = []

        def once(relay, method, path, body, headers):
            calls.append(method)
            if len(calls) == 1:
                raise nomnom.NomnomTransportError("could not reach the relay: reset")
            if len(calls) == 2:
                return 503, b'{"error":"feed-unavailable"}'
            return 409, b'{"error":"post-exists"}'

        monkeypatch.setattr(nomnom, "_http_send_once", once)
        relay = {"url": "https://r.example"}
        # Third attempt says the post exists: the first one landed after all.
        nomnom._relay_put_post(relay, "f" * 22, b"k" * 32, "p1", b"body")
        assert len(calls) == 3
        # Without a retry, the same answer is a real conflict.
        calls[:] = [1, 2]
        with pytest.raises(nomnom.NomnomError, match="409"):
            nomnom._relay_put_post(relay, "f" * 22, b"k" * 32, "p2", b"body")

    def test_long_polls_are_not_retried_and_throttle_carries_the_wait(self, monkeypatch):
        calls = []

        def once(relay, method, path, body, headers):
            calls.append(path)
            if "wait=" in path:
                raise nomnom.NomnomTransportError("could not reach the relay: down")
            return 429, b'{"error":"rate-limited","retry_after":420}'

        monkeypatch.setattr(nomnom, "_http_send_once", once)
        relay = {"url": "https://r.example"}
        with pytest.raises(nomnom.NomnomTransportError):
            nomnom._relay_list_posts(relay, "f" * 22, b"k" * 32, wait_ms=1000)
        assert len(calls) == 1
        with pytest.raises(nomnom.NomnomRateLimited, match="about 7 minutes") as err:
            nomnom._relay_get_feed_meta(relay, "f" * 22, b"k" * 32)
        assert err.value.retry_after == 420 and err.value.exit_code == 5
