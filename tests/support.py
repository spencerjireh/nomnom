"""Helpers shared by the test modules: builders, stubs and the in-process mock relay."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

from ._target import nomnom

# Sealed attachment blobs for tests that fake the relay's post functions:
# (post_id, blob_id) -> sealed bytes. `_file_post` fills it; the autouse
# fixture below serves reads from it and captures uploads into it.
_BLOB_STORE: dict = {}


def _capture_blobs(monkeypatch) -> None:
    """Route attachment uploads into _BLOB_STORE instead of the network."""
    monkeypatch.setattr(
        nomnom,
        "_relay_put_blob",
        lambda relay, fid, key, post_id, blob_id, body: _BLOB_STORE.__setitem__(
            (post_id, blob_id), body
        ),
    )


def _file_post(
    *,
    feed_key,
    feed_id,
    post_id,
    sender_member_id,
    sender_sig_priv_hex,
    sender_sig_pub_hex,
    filename,
    body,
    text="",
    rev=1,
) -> bytes:
    """A sealed post carrying one file, as `nomnom send` makes it. The file's
    sealed blob goes into _BLOB_STORE."""
    att = {
        "bid": "b-" + filename.replace(".", "-")[:40],
        "fn": filename,
        "fs": len(body),
        "ch": nomnom.hashlib.sha256(body).hexdigest(),
        "mime": "application/octet-stream",
    }
    _BLOB_STORE[(post_id, att["bid"])] = nomnom.blob_seal(feed_key=feed_key, data=body)
    return nomnom.feed_seal(
        feed_key=feed_key,
        feed_id=feed_id,
        post_id=post_id,
        sender_member_id=sender_member_id,
        sender_sig_priv_hex=sender_sig_priv_hex,
        sender_sig_pub_hex=sender_sig_pub_hex,
        text=text,
        attachments=[att],
        rev=rev,
    )


def _sent_file(post: dict, feed) -> tuple:
    """Open a post captured from `_relay_put_post` and its one
    attachment. Returns (opened post, filename, file bytes)."""
    opened = nomnom.feed_open(
        feed_key=_TEST_FEED_KEY,
        feed_id=feed.feed_id,
        blob=post["body"],
        expect_post_id=post["post_id"],
    )
    assert len(opened["att"]) == 1
    att = opened["att"][0]
    data = nomnom.blob_open(
        feed_key=_TEST_FEED_KEY,
        blob=_BLOB_STORE[(post["post_id"], att["bid"])],
        attachment=att,
    )
    return opened, att["fn"], data


# ---------- helpers ----------


def make_repo(root: Path, layout: dict) -> None:
    """Create a synthetic file tree.

    layout: nested dict where leaves are str (text content) or bytes (binary).
    """
    for name, val in layout.items():
        p = root / name
        if isinstance(val, dict):
            p.mkdir(parents=True, exist_ok=True)
            make_repo(p, val)
        elif isinstance(val, bytes):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(val)
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(val, encoding="utf-8")


def rels(items) -> list:
    return [it.rel for it in items]


# ---------- scripted bundle CLI (--all / --include / --stdout) ----------

NOMNOM_PATH = Path(__file__).resolve().parent.parent / "nomnom.py"


# ---------- register / unregister ----------


def make_fixture(
    tmp_path,
    text=None,
    binary=None,
    names=None,
    secrets=None,
    prefix="# header\n",
    suffix="# footer\n",
):
    """Build a fixture .py file with a canonical marker block."""
    text = text if text is not None else {".py"}
    binary = binary if binary is not None else {".png"}
    names = names if names is not None else {"Makefile"}
    secrets = secrets if secrets is not None else [".env"]
    parsed = {
        "TEXT_EXTENSIONS": text,
        "BINARY_EXTENSIONS": binary,
        "KNOWN_TEXT_NAMES": names,
        "SECRET_PATTERNS": secrets,
    }
    block = nomnom._emit_block(parsed)
    p = tmp_path / "fixture.py"
    p.write_text(
        f"{prefix}# --- nomnom:extensions ---\n{block}# --- end nomnom:extensions ---\n{suffix}",
        encoding="utf-8",
    )
    return p


# ---------- git/gh bundle helpers ----------


def _git(args: list[str], cwd: Path) -> None:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "nomnom-test",
        "GIT_AUTHOR_EMAIL": "test@nomnom.local",
        "GIT_COMMITTER_NAME": "nomnom-test",
        "GIT_COMMITTER_EMAIL": "test@nomnom.local",
    }
    subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )


def make_git_repo(
    root: Path,
    *,
    initial: dict | None = None,
    message: str = "init",
) -> None:
    root.mkdir(parents=True, exist_ok=True)
    _git(["init", "-q", "-b", "main"], root)
    _git(["config", "user.email", "test@nomnom.local"], root)
    _git(["config", "user.name", "nomnom-test"], root)
    _git(["config", "commit.gpgsign", "false"], root)
    if initial:
        make_repo(root, initial)
        _git(["add", "."], root)
        _git(["commit", "-q", "-m", message], root)


def _make_run_stub(table: dict[tuple[str, ...], tuple[int, str, str]]):
    """Return a stub for nomnom._run that matches by command tuple prefix.

    Captures the original _run at call time so installing the stub via
    monkeypatch doesn't make the fallback recurse.
    """
    original = nomnom._run

    def stub(cmd: list[str], cwd: Path) -> tuple[int, str, str]:
        for k, v in table.items():
            if tuple(cmd[: len(k)]) == k:
                return v
        return original(cmd, cwd)

    return stub


# ---------- cmd_item_pr ----------


def _review_stub(payloads: dict, original_run, diff_called: list | None = None):
    """Stub for nomnom._run that routes review-mode gh calls.

    `payloads` keys (each value is `(rc, stdout, stderr)`):
      "repo_view", "pr_view", "comments", "reviews", "graphql",
      "timeline", "checks", "diff" (optional).
    Anything else falls through to the captured original `_run`.
    """

    def stub(cmd, cwd):
        t = tuple(cmd)
        if t[:3] == ("gh", "repo", "view"):
            return payloads["repo_view"]
        if t[:3] == ("gh", "pr", "view"):
            return payloads["pr_view"]
        if t[:3] == ("gh", "pr", "checks"):
            return payloads.get("checks", (0, "[]", ""))
        if t[:3] == ("gh", "pr", "diff"):
            if diff_called is not None:
                diff_called.append(list(cmd))
            return payloads.get("diff", (0, "", ""))
        if t[:3] == ("gh", "api", "graphql"):
            return payloads.get("graphql", (0, "{}", ""))
        if len(t) >= 3 and t[0] == "gh" and t[1] == "api":
            url = t[2]
            if url.endswith("/comments"):
                return payloads.get("comments", (0, "[]", ""))
            if url.endswith("/reviews"):
                return payloads.get("reviews", (0, "[]", ""))
            if url.endswith("/timeline"):
                return payloads.get("timeline", (0, "[]", ""))
        return original_run(cmd, cwd)

    return stub


def _minimal_pr_payload(number: int = 1) -> str:
    return json.dumps(
        {
            "number": number,
            "url": f"https://github.com/owner/name/pull/{number}",
            "title": "t",
            "body": "",
            "author": {"login": "a"},
            "state": "OPEN",
            "headRefName": "f",
            "baseRefName": "main",
            "labels": [],
            "milestone": None,
            "isDraft": False,
            "createdAt": "2026-01-01T00:00:00Z",
            "updatedAt": "2026-01-01T00:00:00Z",
            "commits": [],
            "files": [],
            "closingIssuesReferences": [],
        }
    )


# ---------- LAN transfer (trust-on-first-use model) ----------


def _mk_ident(device_id, name):
    """Build an identity dict with a real long-term DH keypair."""
    priv, pub = nomnom._dh_keypair()
    return {
        "device_id": device_id,
        "name": name,
        "ik_priv": format(priv, "x"),
        "ik_pub": format(pub, "x"),
    }


_MOCK_RELAYS: dict = {}


class _MockRelay:
    """An in-process Worker stand-in for the /feeds/* surface. Verifies both
    auth schemes the way the real Worker does (relay HMAC on POST /feeds and
    GET /auth; the auth key registered at mint everywhere else, with one 401
    for both an unknown feed and a wrong key), keeps feeds + posts in
    dicts, and serves the long-poll on /feeds/:id/posts. Used by integration
    tests to exercise the Python HTTP client without touching Cloudflare."""

    def __init__(self, secret: str = "test-secret"):
        import hashlib as _h
        import hmac as _hm
        import http.server
        import json as _json
        import re
        import socketserver
        import threading as _t
        import time as _time

        self.secret = secret
        # Set to a byte count to make attachment uploads above it fail 507.
        self.quota = None
        # feed_id -> {"created_at", "members": {mid: card}, "seq",
        #   "rows": {post_id: {seq, post_id, created_at, size, rev, pinned, deleted}},
        #   "bodies": {(post_id, rev): bytes}, "blobs": {(post_id, blob_id): bytes}}
        self.feeds: dict = {}
        self.lock = _t.Lock()
        self.post_event = _t.Event()

        relay = self

        def _check_mac(handler, key: bytes, prefix: str) -> bool:
            auth = handler.headers.get("Authorization", "")
            if not auth.startswith(prefix):
                handler.send_error(401, "missing-mac")
                return False
            rest = auth[len(prefix) :]
            if ":" not in rest:
                handler.send_error(401, "bad-mac")
                return False
            ts, mac = rest.split(":", 1)
            try:
                ts_int = int(ts)
            except ValueError:
                handler.send_error(401, "bad-mac")
                return False
            if abs(int(_time.time()) - ts_int) > 300:
                handler.send_error(401, "clock-skew")
                return False
            path_only, _, query = handler.path.partition("?")
            pairs = sorted(
                tuple(kv.split("=", 1))
                for kv in query.split("&")
                if "=" in kv and kv[:5] != "auth="
            )
            canon = "&".join(f"{k}={v}" for k, v in pairs)
            body_hash = handler.headers.get("X-Nomnom-Sha256", "")
            msg = f"{handler.command}\n{path_only}\n{canon}\n{ts}\n{body_hash}".encode()
            expected = _hm.new(key, msg, _h.sha256).hexdigest()
            if not _hm.compare_digest(expected, mac.lower()):
                body = b'{"error":"unauthorized"}'
                handler.send_response(401)
                handler.send_header("Content-Type", "application/json")
                handler.send_header("Content-Length", str(len(body)))
                handler.end_headers()
                handler.wfile.write(body)
                return False
            return True

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a, **kw):  # silence test noise
                pass

            def _json(self, status: int, obj) -> None:
                body = _json.dumps(obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _empty(self, status: int) -> None:
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def _query(self) -> dict:
                q = self.path.split("?", 1)[1] if "?" in self.path else ""
                out: dict = {}
                for kv in q.split("&"):
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        try:
                            out[k] = int(v)
                        except ValueError:
                            pass
                return out

            def _feed(self):
                """Verify the feed-key MAC and return (feed_id, feed, subpath) or None."""
                path = self.path.split("?", 1)[0]
                m = re.match(r"^/feeds/([A-Za-z0-9_-]{22})(/.*)?$", path)
                if not m:
                    self.send_error(404, "not-found")
                    return None
                feed_id = m.group(1)
                with relay.lock:
                    feed = relay.feeds.get(feed_id)
                key = feed["auth_key"] if feed is not None else b"\x00" * 32
                # An unknown feed is checked against a dummy key, which never
                # matches, so it gets the same 401 as a wrong key.
                if not _check_mac(self, key, "NMNM-FEEDKEY-SHA256 "):
                    return None
                return feed_id, feed, m.group(2) or ""

            def do_GET(self):
                path = self.path.split("?", 1)[0]
                if path == "/health":
                    self._json(200, {"ok": True, "version": "test", "schema": 3})
                    return
                if path == "/auth":
                    if _check_mac(self, relay.secret.encode(), "NMNM-HMAC-SHA256 "):
                        self._empty(204)
                    return
                got = self._feed()
                if got is None:
                    return
                feed_id, feed, sub = got
                if sub == "/meta":
                    self._json(
                        200, {"created_at": feed["created_at"], "last_used_at": feed["created_at"]}
                    )
                    return
                if sub == "/members":
                    with relay.lock:
                        members = list(feed["members"].values())
                    self._json(200, {"members": members, "cursor": len(members)})
                    return
                if sub == "/posts":
                    q = self._query()
                    since = q.get("since", 0)
                    deadline = _time.time() + q.get("wait", 0) / 1000.0
                    while True:
                        with relay.lock:
                            fresh = sorted(
                                (dict(r) for r in feed["rows"].values() if r["seq"] > since),
                                key=lambda r: r["seq"],
                            )
                        if fresh or _time.time() >= deadline:
                            self._json(200, {"posts": fresh})
                            return
                        relay.post_event.wait(0.1)
                        relay.post_event.clear()
                m = re.match(r"^/posts/([A-Za-z0-9_-]{1,128})()$", sub) or re.match(
                    r"^/posts/([A-Za-z0-9_-]{1,128})/rev/(\d+)$", sub
                )
                mb = re.match(r"^/posts/([A-Za-z0-9_-]{1,128})/blobs/([A-Za-z0-9_-]{1,64})$", sub)
                if m or mb:
                    with relay.lock:
                        if mb:
                            val = feed["blobs"].get((mb.group(1), mb.group(2)))
                        else:
                            val = feed["bodies"].get((m.group(1), int(m.group(2) or 1)))
                    if val is None:
                        self._json(404, {"error": "not-found"})
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(val)))
                    self.end_headers()
                    self.wfile.write(val)
                    return
                self.send_error(404, "not-found")

            def do_POST(self):
                path = self.path.split("?", 1)[0]
                if path != "/feeds":
                    self.send_error(404, "not-found")
                    return
                if not _check_mac(self, relay.secret.encode(), "NMNM-HMAC-SHA256 "):
                    return
                clen = int(self.headers.get("Content-Length", "0"))
                try:
                    body = _json.loads(self.rfile.read(clen) or b"{}")
                    card = body["member_card"]
                    mid = card["member_id"]
                    feed_id = body["feed_id"]
                    auth_key = bytes.fromhex(body["auth_key"])
                except (ValueError, KeyError, TypeError):
                    self._json(400, {"error": "bad-member-card"})
                    return
                if not re.match(r"^[A-Za-z0-9_-]{22}$", feed_id) or len(auth_key) != 32:
                    self._json(400, {"error": "bad-feed-id"})
                    return
                now = int(_time.time())
                with relay.lock:
                    if feed_id in relay.feeds:
                        self._json(409, {"error": "feed-exists"})
                        return
                    relay.feeds[feed_id] = {
                        "auth_key": auth_key,
                        "created_at": now,
                        "members": {mid: dict(card, joined_at=now)},
                        "seq": 0,
                        "rows": {},
                        "bodies": {},
                        "blobs": {},
                    }
                self._json(201, {"feed_id": feed_id, "created_at": now})

            def do_PUT(self):
                got = self._feed()
                if got is None:
                    return
                feed_id, feed, sub = got
                clen = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(clen) if clen > 0 else b""
                # The signature covered the declared hash; the body must match it.
                declared = self.headers.get("X-Nomnom-Sha256", "")
                if (body or declared) and _h.sha256(body).hexdigest() != declared:
                    self._json(400, {"error": "body-hash-mismatch"})
                    return
                m = re.match(r"^/members/([A-Za-z0-9_-]{8,64})$", sub)
                if m:
                    try:
                        card = _json.loads(body)
                    except ValueError:
                        self._json(400, {"error": "bad-json"})
                        return
                    with relay.lock:
                        feed["members"][m.group(1)] = dict(card, joined_at=int(_time.time()))
                    self._empty(204)
                    return
                m = re.match(r"^/posts/([A-Za-z0-9_-]{1,128})$", sub)
                if m:
                    if clen > 256 * 1024 * 1024:
                        self._json(413, {"error": "payload-too-large"})
                        return
                    sid = m.group(1)
                    with relay.lock:
                        if sid in feed["rows"]:
                            self._json(409, {"error": "post-exists"})
                            return
                        feed["bodies"][(sid, 1)] = body
                        feed["seq"] += 1
                        feed["rows"][sid] = {
                            "seq": feed["seq"],
                            "post_id": sid,
                            "created_at": int(_time.time()),
                            "size": len(body),
                            "rev": 1,
                            "pinned": 0,
                            "deleted": 0,
                        }
                    relay.post_event.set()
                    self._empty(204)
                    return
                m = re.match(r"^/posts/([A-Za-z0-9_-]{1,128})/rev/(\d+)$", sub)
                if m:
                    sid, rev = m.group(1), int(m.group(2))
                    with relay.lock:
                        row = feed["rows"].get(sid)
                        if row is None or row["deleted"]:
                            self._json(404, {"error": "not-found"})
                            return
                        if rev != row["rev"] + 1:
                            self._json(409, {"error": "rev-conflict"})
                            return
                        feed["bodies"].pop((sid, row["rev"]), None)
                        feed["bodies"][(sid, rev)] = body
                        feed["seq"] += 1
                        row.update(seq=feed["seq"], rev=rev, size=len(body))
                    relay.post_event.set()
                    self._empty(204)
                    return
                m = re.match(r"^/posts/([A-Za-z0-9_-]{1,128})/pin$", sub)
                if m:
                    self._pin(feed, m.group(1), 1)
                    return
                m = re.match(r"^/posts/([A-Za-z0-9_-]{1,128})/blobs/([A-Za-z0-9_-]{1,64})$", sub)
                if m:
                    key = (m.group(1), m.group(2))
                    with relay.lock:
                        if key in feed["blobs"]:
                            self._json(409, {"error": "blob-exists"})
                            return
                        if relay.quota is not None and len(body) > relay.quota:
                            self._json(507, {"error": "quota-exceeded"})
                            return
                        feed["blobs"][key] = body
                    self._empty(204)
                    return
                self.send_error(404, "not-found")

            def _pin(self, feed, sid: str, want: int) -> None:
                with relay.lock:
                    row = feed["rows"].get(sid)
                    if row is None or row["deleted"]:
                        self._json(404, {"error": "not-found"})
                        return
                    if row["pinned"] != want:
                        feed["seq"] += 1
                        row.update(seq=feed["seq"], pinned=want)
                relay.post_event.set()
                self._empty(204)

            def do_DELETE(self):
                got = self._feed()
                if got is None:
                    return
                feed_id, feed, sub = got
                if sub in ("", "/"):
                    with relay.lock:
                        relay.feeds.pop(feed_id, None)
                    self._empty(204)
                    return
                m = re.match(r"^/members/([A-Za-z0-9_-]{8,64})$", sub)
                if m:
                    with relay.lock:
                        feed["members"].pop(m.group(1), None)
                    self._empty(204)
                    return
                m = re.match(r"^/posts/([A-Za-z0-9_-]{1,128})/pin$", sub)
                if m:
                    self._pin(feed, m.group(1), 0)
                    return
                m = re.match(r"^/posts/([A-Za-z0-9_-]{1,128})$", sub)
                if m:
                    sid = m.group(1)
                    with relay.lock:
                        row = feed["rows"].get(sid)
                        if row is None or row["deleted"]:
                            self._json(404, {"error": "not-found"})
                            return
                        feed["bodies"].pop((sid, row["rev"]), None)
                        for key in [k for k in feed["blobs"] if k[0] == sid]:
                            del feed["blobs"][key]
                        feed["seq"] += 1
                        row.update(seq=feed["seq"], size=0, pinned=0, deleted=1)
                    relay.post_event.set()
                    self._empty(204)
                    return
                self.send_error(404, "not-found")

        # ThreadingTCPServer so concurrent requests don't serialize: a
        # long-poll GET must not block a subsequent PUT.
        class _ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
            allow_reuse_address = True
            daemon_threads = True

        server = _ThreadingTCPServer(("127.0.0.1", 0), Handler, bind_and_activate=True)
        self.server = server
        self.port = server.server_address[1]
        self.thread = _t.Thread(target=server.serve_forever, daemon=True)
        self.thread.start()
        _MOCK_RELAYS[self.url()] = self

    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def cfg(self) -> dict:
        # Loopback dev server: opt into private addresses so _relay_open's
        # per-request SSRF guard allows it (the legitimate --allow-private path).
        return {"url": self.url(), "secret": self.secret, "allow_private": True}

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


def _selftest_card() -> dict:
    return {
        "member_id": nomnom.secrets.token_hex(16),
        "identity_pubkey": "00" * 32,
        "name": "test-device",
    }


def _mint(cfg: dict) -> tuple[str, bytes]:
    """Mint a throwaway feed on the mock relay; returns (feed_id, auth_key)."""
    fid = nomnom.secrets.token_urlsafe(16)
    key = nomnom.secrets.token_bytes(32)
    nomnom._relay_mint_feed(
        cfg,
        feed_id=fid,
        auth_key=key,
        member_card=_selftest_card(),
    )
    return fid, key


def mock_relay_bytes(cfg: dict) -> list:
    """Every stored body and blob on the mock relay behind `cfg`."""
    relay = _MOCK_RELAYS[cfg["url"]]
    out = []
    for feed in relay.feeds.values():
        out += list(feed["bodies"].values()) + list(feed["blobs"].values())
    return out


_TEST_FEED_KEY = bytes(range(32))
_OTHER_FEED_KEY = bytes(range(1, 33))
_FEED_KW = {
    "relay_url": "https://relay.example.com",
    "auth_key": "11" * 32,
    "feed_key": _TEST_FEED_KEY.hex(),
}


def _make_feed(name: str = "home", feed_id: str = "k4n2pX9qLm3T") -> nomnom.Feed:
    return nomnom.Feed(
        name=name,
        feed_id=feed_id,
        joined_at=1_700_000_000,
        member_id="a" * 32,
        **_FEED_KW,
    )


# ---------- the feed: cache, sync, commands, TUI screen ----------


def _cached(sid: str, **over) -> dict:
    """A post in the cache's form."""
    return {
        "sid": sid,
        "seq": 1,
        "rev": 1,
        "pinned": False,
        "pa": 1_800_000_000,
        "ea": 0,
        "smid": "m",
        "sik": "ab" * 32,
        "sender": "bob",
        "text": f"text of {sid}",
        "att": [],
        **over,
    }


def _by(posts, short):
    return next(p for p in posts.values() if nomnom._short_id(p["sid"]) == short)
