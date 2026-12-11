"""The relay HTTP client, against an in-process mock relay."""

from __future__ import annotations

import json
import os
import threading
import time

import pytest

from ._target import nomnom
from .support import (
    _TEST_FEED_KEY,
    _mint,
    _selftest_card,
    mock_relay_bytes,
)


class TestRelayConfig:
    def test_load_returns_none_when_absent(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        assert nomnom._load_relay_config() is None

    def test_save_then_load_round_trip(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        nomnom._save_relay_config("https://relay.example/", "secret-abc")
        cfg = nomnom._load_relay_config()
        assert cfg is not None
        # trailing slash stripped
        assert cfg["url"] == "https://relay.example"
        assert cfg["secret"] == "secret-abc"

    def test_saved_file_is_mode_600(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        nomnom._save_relay_config("https://relay.example", "x")
        path = tmp_path / "nomnom" / "relay.json"
        mode = path.stat().st_mode & 0o777
        assert mode == 0o600

    def test_load_rejects_malformed_url(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        # write a bad URL by hand (bypassing _save_relay_config)
        (tmp_path / "nomnom").mkdir()
        (tmp_path / "nomnom" / "relay.json").write_text(
            '{"url": "ftp://nope", "secret": "x"}',
            encoding="utf-8",
        )
        assert nomnom._load_relay_config() is None

    def test_clear_removes_file(self, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        nomnom._save_relay_config("https://relay.example", "x")
        nomnom._relay_clear_config()
        assert nomnom._load_relay_config() is None
        # second call is a no-op (does not raise)
        nomnom._relay_clear_config()


class TestRelayHmac:
    def test_headers_have_expected_shape(self):
        h = nomnom._relay_hmac_headers("secret-xyz", "PUT", "/posts/abc")
        assert h["User-Agent"].startswith("nomnom-relay-client/")
        auth = h["Authorization"]
        assert auth.startswith("NMNM-HMAC-SHA256 ")
        rest = auth[len("NMNM-HMAC-SHA256 ") :]
        ts, mac = rest.split(":", 1)
        assert ts.isdigit() and int(ts) > 0
        # 64 hex chars = 32 byte HMAC-SHA256
        assert len(mac) == 64 and all(c in "0123456789abcdef" for c in mac)

    def test_signature_is_deterministic_for_fixed_ts(self, monkeypatch):
        # Pin time so the timestamp is stable, then check the MAC matches a
        # hand-computed value.
        monkeypatch.setattr(nomnom.time, "time", lambda: 1_700_000_000)
        h = nomnom._relay_hmac_headers("topsecret", "GET", "/posts/foo?wait=5&since=2")
        # method, path, sorted query, timestamp, empty body hash
        msg = b"GET\n/posts/foo\nsince=2&wait=5\n1700000000\n"
        import hashlib as _h
        import hmac as _hmac

        expected = _hmac.new(b"topsecret", msg, _h.sha256).hexdigest()
        assert h["Authorization"].endswith(":" + expected)


class TestRelayHttp:
    def test_health_works_without_auth(self, mock_relay):
        assert nomnom._relay_health(mock_relay.cfg()) is True

    def test_mint_then_post_round_trip(self, mock_relay):
        cfg = mock_relay.cfg()
        fid, key = _mint(cfg)
        st, _ = nomnom._feed_request(
            cfg, key, "PUT", f"/feeds/{fid}/posts/abc-xyz", body=b"hello world"
        )
        assert st == 204
        st, got = nomnom._feed_request(cfg, key, "GET", f"/feeds/{fid}/posts/abc-xyz")
        assert (st, got) == (200, b"hello world")
        # Broadcast model: a second GET still finds it.
        st, got = nomnom._feed_request(cfg, key, "GET", f"/feeds/{fid}/posts/abc-xyz")
        assert (st, got) == (200, b"hello world")

    def test_put_conflict_is_409(self, mock_relay):
        cfg = mock_relay.cfg()
        fid, key = _mint(cfg)
        assert (
            nomnom._feed_request(cfg, key, "PUT", f"/feeds/{fid}/posts/dupe", body=b"first")[0]
            == 204
        )
        st, body = nomnom._feed_request(cfg, key, "PUT", f"/feeds/{fid}/posts/dupe", body=b"second")
        assert st == 409
        with pytest.raises(nomnom.NomnomError):
            nomnom._raise_feed_error(st, body)

    def test_bad_secret_is_401(self, mock_relay):
        cfg = dict(mock_relay.cfg())
        cfg["secret"] = "wrong"
        with pytest.raises(nomnom.NomnomError) as exc:
            _mint(cfg)
        assert "auth" in str(exc.value).lower() or "secret" in str(exc.value).lower()

    def test_mint_taken_id_says_join(self, mock_relay):
        cfg = mock_relay.cfg()
        fid, key = _mint(cfg)
        with pytest.raises(nomnom.NomnomError, match="nomnom join"):
            nomnom._relay_mint_feed(
                cfg,
                feed_id=fid,
                auth_key=key,
                member_card=_selftest_card(),
            )

    def test_unknown_feed_and_wrong_key_are_the_same_auth_error(self, mock_relay):
        cfg = mock_relay.cfg()
        fid, _key = _mint(cfg)
        with pytest.raises(nomnom.NomnomAuthError) as wrong_key:
            nomnom._relay_get_feed_meta(cfg, fid, b"\x07" * 32)
        with pytest.raises(nomnom.NomnomAuthError) as unknown:
            nomnom._relay_get_feed_meta(
                cfg,
                nomnom.secrets.token_urlsafe(16),
                b"\x07" * 32,
            )
        assert str(wrong_key.value) == str(unknown.value)

    def test_oversized_body_rejected_client_side(self, mock_relay):
        with pytest.raises(nomnom.NomnomError) as exc:
            nomnom._relay_put_post(
                {"url": "http://127.0.0.1"},
                "feedfeedfeed",
                b"k" * 32,
                "abc",
                b"\x00" * (nomnom._RELAY_MAX_BODY + 1),
            )
        assert "too large" in str(exc.value).lower()

    def test_self_test_round_trip(self, mock_relay):
        rc, msg = nomnom._relay_self_test(mock_relay.cfg())
        assert rc == 0 and "ok" in msg

    def test_self_test_deletes_its_throwaway_feed(self, mock_relay):
        rc, _ = nomnom._relay_self_test(mock_relay.cfg())
        assert rc == 0
        assert mock_relay.feeds == {}

    def test_self_test_reports_wrong_secret(self, mock_relay):
        cfg = dict(mock_relay.cfg())
        cfg["secret"] = "wrong"
        rc, msg = nomnom._relay_self_test(cfg)
        assert rc == 1
        assert "secret" in msg.lower() or "auth" in msg.lower()

    def test_slots_long_poll_returns_on_arrival(self, mock_relay):
        """Receiver starts polling first; sender PUTs; receiver should wake up."""
        cfg = mock_relay.cfg()
        fid, key = _mint(cfg)
        result_q: list = []

        def receiver():
            st, body = nomnom._feed_request(
                cfg, key, "GET", f"/feeds/{fid}/posts?since=0&wait=3000"
            )
            result_q.append((st, json.loads(body)["posts"]))

        t = threading.Thread(target=receiver, daemon=True)
        t.start()
        time.sleep(0.2)  # let the poller establish
        nomnom._feed_request(cfg, key, "PUT", f"/feeds/{fid}/posts/lp", body=b"delivered")
        t.join(timeout=2.0)
        assert len(result_q) == 1
        st, slots = result_q[0]
        assert st == 200
        assert [s["post_id"] for s in slots] == ["lp"]
        assert slots[0]["seq"] == 1

    def test_slots_long_poll_timeout_returns_empty(self, mock_relay):
        cfg = mock_relay.cfg()
        fid, key = _mint(cfg)
        st, body = nomnom._feed_request(cfg, key, "GET", f"/feeds/{fid}/posts?since=0&wait=300")
        assert st == 200 and json.loads(body)["posts"] == []

    def test_delete_post_then_404(self, mock_relay):
        cfg = mock_relay.cfg()
        fid, key = _mint(cfg)
        nomnom._feed_request(cfg, key, "PUT", f"/feeds/{fid}/posts/gone", body=b"x")
        assert nomnom._feed_request(cfg, key, "DELETE", f"/feeds/{fid}/posts/gone")[0] == 204
        assert nomnom._feed_request(cfg, key, "DELETE", f"/feeds/{fid}/posts/gone")[0] == 404
        assert nomnom._feed_request(cfg, key, "GET", f"/feeds/{fid}/posts/gone")[0] == 404


class TestFeedOverHttp:
    """The whole post lifecycle through the real HTTP client: one device
    posts, a second reads; then edit, pin and delete, each seen through the
    change cursor."""

    @pytest.fixture
    def pair(self, mock_relay, tmp_path, monkeypatch):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        cfg = mock_relay.cfg()
        ident = nomnom._load_identity()
        fid = nomnom.secrets.token_urlsafe(16)
        key = nomnom.secrets.token_bytes(32)
        alice_id, bob_id = "a" * 32, "b" * 32
        nomnom._relay_mint_feed(
            cfg,
            feed_id=fid,
            auth_key=key,
            member_card={
                "member_id": alice_id,
                "identity_pubkey": ident["sig_pub"],
                "name": "alice",
            },
        )
        nomnom._relay_put_member(
            cfg,
            fid,
            key,
            bob_id,
            {"member_id": bob_id, "identity_pubkey": "11" * 32, "name": "bob"},
        )

        def device(member_id: str) -> nomnom.Feed:
            return nomnom.Feed(
                name="channel",
                feed_id=fid,
                relay_url=cfg["url"],
                auth_key=key.hex(),
                feed_key=_TEST_FEED_KEY.hex(),
                joined_at=1,
                member_id=member_id,
                allow_private=True,
            )

        alice, bob = device(alice_id), device(bob_id)
        store = nomnom._empty_feeds_config()
        nomnom._add_or_replace_feed(store, alice)
        nomnom._save_feeds_config(store)
        nomnom._refresh_roster(bob, cfg, key)
        return cfg, key, alice, bob, ident

    def _ctx(self, cfg, key, feed) -> dict:
        return dict(feed=feed, relay=cfg, auth_key=key, feed_key=_TEST_FEED_KEY)

    def test_post_with_text_and_two_files_reaches_the_other_device(
        self, pair, tmp_path, monkeypatch
    ):
        cfg, key, alice, bob, _ = pair
        slot, others = nomnom._feed_post(
            alice,
            "see attached #work",
            [("a.txt", b"alpha"), ("photo.png", b"\x89PNG....")],
        )
        assert others == 1
        rows = nomnom._relay_list_posts(cfg, alice.feed_id, key)
        assert [(r["post_id"], r["rev"], r["deleted"]) for r in rows] == [(slot, 1, 0)]

        out = tmp_path / "inbox"
        out.mkdir()
        monkeypatch.chdir(out)
        post = nomnom._fetch_post(**self._ctx(cfg, key, bob), post_id=slot)
        assert post["sender"] == "alice"
        assert post["text"] == "see attached #work"
        assert [(a["fn"], a["fs"]) for a in post["att"]] == [("a.txt", 5), ("photo.png", 8)]
        saved = nomnom._feed_save_attachments(bob, post, out)
        assert [p.name for p in saved] == ["a.txt", "photo.png"]
        assert (out / "a.txt").read_bytes() == b"alpha"
        assert (out / "photo.png").read_bytes() == b"\x89PNG...."
        # The relay holds ciphertext only.
        assert all(b"alpha" not in v for v in mock_relay_bytes(cfg))

    def test_edit_pin_and_delete_travel_through_the_cursor(self, pair):
        cfg, key, alice, bob, ident = pair
        slot, _ = nomnom._feed_post(alice, "first draft", [("a.txt", b"alpha")])
        post = nomnom._fetch_post(**self._ctx(cfg, key, bob), post_id=slot)
        cursor = nomnom._relay_list_posts(cfg, alice.feed_id, key)[-1]["seq"]

        edited = nomnom.feed_seal(
            feed_key=_TEST_FEED_KEY,
            feed_id=alice.feed_id,
            post_id=slot,
            sender_member_id=alice.member_id,
            sender_sig_priv_hex=ident["sig_priv"],
            sender_sig_pub_hex=ident["sig_pub"],
            text="final",
            attachments=post["att"],
            rev=2,
            posted_at=post["pa"],
            edited_at=post["pa"] + 60,
        )
        nomnom._relay_put_post(cfg, alice.feed_id, key, slot, edited, rev=2)
        (row,) = nomnom._relay_list_posts(cfg, alice.feed_id, key, since_seq=cursor)
        assert (row["post_id"], row["rev"]) == (slot, 2)
        again = nomnom._fetch_post(**self._ctx(cfg, key, bob), post_id=slot, rev=2)
        assert (again["text"], again["pa"], again["ea"]) == ("final", post["pa"], post["pa"] + 60)
        # The attachment is untouched by a text edit.
        assert (
            nomnom._fetch_attachment(
                **self._ctx(cfg, key, bob),
                post_id=slot,
                attachment=again["att"][0],
            )
            == b"alpha"
        )
        # The old revision is gone, and asking for it is not an error.
        assert nomnom._fetch_post(**self._ctx(cfg, key, bob), post_id=slot, rev=1) is None

        # A second device still on revision 1 loses the race, and is told so.
        with pytest.raises(nomnom.NomnomError, match="changed on another device"):
            nomnom._relay_put_post(cfg, alice.feed_id, key, slot, edited, rev=2)

        nomnom._relay_set_pinned(cfg, alice.feed_id, key, slot, True)
        nomnom._relay_set_pinned(cfg, alice.feed_id, key, slot, True)  # no-op
        rows = nomnom._relay_list_posts(cfg, alice.feed_id, key, since_seq=row["seq"])
        assert [(r["pinned"], r["seq"]) for r in rows] == [(1, row["seq"] + 1)]

        nomnom._relay_delete_post(cfg, alice.feed_id, key, slot)
        nomnom._relay_delete_post(cfg, alice.feed_id, key, slot)  # already gone: fine
        (tomb,) = nomnom._relay_list_posts(cfg, alice.feed_id, key, since_seq=rows[0]["seq"])
        assert (tomb["deleted"], tomb["size"], tomb["pinned"]) == (1, 0, 0)
        assert nomnom._fetch_post(**self._ctx(cfg, key, bob), post_id=slot, rev=2) is None
        assert nomnom._relay_get_blob(cfg, alice.feed_id, key, slot, post["att"][0]["bid"]) is None
        with pytest.raises(nomnom.NomnomError, match="not found"):
            nomnom._relay_set_pinned(cfg, alice.feed_id, key, slot, True)

    def test_a_full_channel_says_so(self, pair, mock_relay):
        cfg, key, alice, _bob, _ = pair
        mock_relay.quota = 10
        with pytest.raises(nomnom.NomnomError, match="channel is full"):
            nomnom._feed_post(alice, "", [("big.bin", b"x" * 100)])
        # Nothing was published.
        assert nomnom._relay_list_posts(cfg, alice.feed_id, key) == []

    def test_post_needs_something_and_caps_attachments(self, pair):
        _cfg, _key, alice, _bob, _ = pair
        with pytest.raises(nomnom.NomnomError, match="nothing to post"):
            nomnom._feed_post(alice, "", [])
        with pytest.raises(nomnom.NomnomError, match="too many attachments"):
            nomnom._feed_post(alice, "", [(f"{i}.txt", b"x") for i in range(33)])

    def test_a_swapped_attachment_is_rejected(self, pair, mock_relay):
        cfg, key, alice, bob, _ = pair
        slot, _ = nomnom._feed_post(alice, "", [("a.txt", b"alpha")])
        post = nomnom._fetch_post(**self._ctx(cfg, key, bob), post_id=slot)
        # A relay (or anyone with the password) swaps in another valid blob.
        feed = mock_relay.feeds[alice.feed_id]
        bkey = (slot, post["att"][0]["bid"])
        feed["blobs"][bkey] = nomnom.blob_seal(feed_key=_TEST_FEED_KEY, data=b"omega")
        with pytest.raises(nomnom.NomnomError, match="attachment rejected"):
            nomnom._fetch_attachment(
                **self._ctx(cfg, key, bob),
                post_id=slot,
                attachment=post["att"][0],
            )


class TestDefenseInDepth:
    """Regression coverage for Commit D — content-length cap, SSRF allowlist,
    tmp-file permission race, poll-worker error surfacing."""

    def test_save_relay_config_refuses_loopback_by_default(
        self,
        tmp_path,
        monkeypatch,
    ):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        with pytest.raises(nomnom.NomnomError, match="private/loopback"):
            nomnom._save_relay_config("http://127.0.0.1:8787", "secret")

    def test_save_relay_config_refuses_metadata_address(
        self,
        tmp_path,
        monkeypatch,
    ):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        with pytest.raises(nomnom.NomnomError, match="private/loopback"):
            nomnom._save_relay_config("http://169.254.169.254/", "secret")

    def test_save_relay_config_accepts_loopback_with_allow_private(
        self,
        tmp_path,
        monkeypatch,
    ):
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        nomnom._save_relay_config(
            "http://127.0.0.1:8787",
            "secret",
            allow_private=True,
        )
        cfg = nomnom._load_relay_config()
        assert cfg["url"] == "http://127.0.0.1:8787"

    def test_save_relay_config_unresolvable_host_is_allowed(
        self,
        tmp_path,
        monkeypatch,
    ):
        """DNS failure should not block save — self-test catches genuinely
        broken Workers, and a hostname that doesn't resolve isn't an SSRF
        vector by itself."""
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        nomnom._save_relay_config("https://relay.example.invalid", "secret")
        cfg = nomnom._load_relay_config()
        assert cfg["secret"] == "secret"

    def test_save_relay_config_tmp_file_never_world_readable(
        self,
        tmp_path,
        monkeypatch,
    ):
        """The tmp file must be mode 0o600 before any content lands, never
        the default umask 0o644. _atomic_write_text calls fchmod immediately
        after mkstemp so the umask window is closed before write()."""
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
        captured_modes: list = []
        original_fchmod = os.fchmod

        def watched_fchmod(fd, mode):
            captured_modes.append(mode)
            return original_fchmod(fd, mode)

        monkeypatch.setattr(nomnom.os, "fchmod", watched_fchmod)
        nomnom._save_relay_config(
            "http://127.0.0.1:8787",
            "secret",
            allow_private=True,
        )
        assert captured_modes == [0o600]

    def test_relay_request_rejects_oversized_content_length(
        self,
        mock_relay,
        monkeypatch,
    ):
        """Hostile relay declaring a huge body must be refused before read()."""
        cfg = mock_relay.cfg()

        class _BadResp:
            status = 200

            def getheader(self, name, default=None):
                if name.lower() == "content-length":
                    return str(nomnom._RELAY_MAX_BODY + 1024)
                return default

            def read(self, *_a, **_kw):
                raise AssertionError("should not be called")

        class _BadConn:
            def request(self, *_a, **_kw):
                pass

            def getresponse(self):
                return _BadResp()

            def close(self):
                pass

        monkeypatch.setattr(nomnom, "_relay_open", lambda _r: _BadConn())
        with pytest.raises(nomnom.NomnomError, match="oversized body"):
            nomnom._relay_request(cfg, "GET", "/posts/x")
