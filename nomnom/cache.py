"""The local post cache (cache.db) and syncing it from the relay."""

from __future__ import annotations

import json
import os
from pathlib import Path

from .errors import (
    NomnomAuthError,
    NomnomError,
    NomnomRateLimited,
    NomnomTransportError,
)
from .posting import (
    _fetch_post,
    _post_sender_name,
    _refresh_roster,
)
from .relay import (
    _relay_list_posts,
)
from .store import (
    Feed,
    _feed_ctx,
    _nomnom_config_dir,
    _persist_members_cache,
)

# ---------- the feed: local cache, sync, and actions ----------
#
# `receive` treats the channel as a drop box: save what arrives, once. The
# feed commands and the TUI feed screen treat it as what it is, a list of
# posts that can be edited, pinned and deleted from any device. For that the
# device keeps its own copy of the feed in a small SQLite file, cache.db, next
# to feeds.json, and keeps it equal to the relay's with the relay's change
# counter (see `_relay_list_posts`).
#
# The cache holds decrypted post text, so it is created 0600 like the other
# config files. It holds no attachment bytes. It is only ever a copy: deleting
# it loses nothing, the next sync rebuilds it. `nomnom reset` removes it with
# the rest of the config dir, and joining a different channel drops it.

_CACHE_SCHEMA = 2
_FEED_PAGE = 20  # posts `nomnom feed` prints unless told otherwise


def _cache_path() -> Path:
    return _nomnom_config_dir() / "cache.db"


def _cache_open(path: Path | None = None):
    """Open (creating if needed) the feed cache. Returns a sqlite3 connection.

    A cache written by a different schema version is emptied instead of
    migrated: everything in it can be fetched again."""
    import sqlite3  # lazy: only the feed commands pay for it

    path = path or _cache_path()
    fresh = not path.exists()
    db = sqlite3.connect(str(path))
    if fresh:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    if db.execute("PRAGMA user_version").fetchone()[0] != _CACHE_SCHEMA:
        with db:
            db.execute("DROP TABLE IF EXISTS posts")
            db.execute("DROP TABLE IF EXISTS cursors")
            db.execute(
                "CREATE TABLE posts ("
                " feed_id TEXT NOT NULL, sid TEXT NOT NULL, seq INTEGER NOT NULL,"
                " rev INTEGER NOT NULL, pinned INTEGER NOT NULL,"
                " pa INTEGER NOT NULL, ea INTEGER NOT NULL,"
                " smid TEXT NOT NULL, sik TEXT NOT NULL, sender TEXT NOT NULL,"
                " text TEXT NOT NULL, att TEXT NOT NULL,"
                " PRIMARY KEY (feed_id, sid))",
            )
            db.execute(
                "CREATE TABLE cursors ( feed_id TEXT PRIMARY KEY, cursor INTEGER NOT NULL)",
            )
            db.execute(f"PRAGMA user_version = {_CACHE_SCHEMA}")
    return db


_CACHE_COLS = ("sid", "seq", "rev", "pinned", "pa", "ea", "smid", "sik", "sender", "text", "att")


def _cache_load(db, feed_id: str) -> tuple[dict[str, dict], int]:
    """Every cached post of `feed_id`, by slot id, and the sync cursor."""
    posts: dict[str, dict] = {}
    rows = db.execute(
        f"SELECT {', '.join(_CACHE_COLS)} FROM posts WHERE feed_id = ?",
        (feed_id,),
    )
    for row in rows:
        post = dict(zip(_CACHE_COLS, row))
        post["pinned"] = bool(post["pinned"])
        try:
            post["att"] = json.loads(post["att"])
        except ValueError:
            post["att"] = []
        posts[post["sid"]] = post
    cur = db.execute(
        "SELECT cursor FROM cursors WHERE feed_id = ?",
        (feed_id,),
    ).fetchone()
    return posts, int(cur[0]) if cur else 0


def _cache_apply(
    db,
    feed_id: str,
    *,
    put: list[dict] | tuple = (),
    remove: list[str] | tuple = (),
    cursor: int | None = None,
) -> None:
    """Apply one sync step in one transaction: all of it lands or none does.

    The cursor only ever moves forward."""
    with db:
        for sid in remove:
            db.execute(
                "DELETE FROM posts WHERE feed_id = ? AND sid = ?",
                (feed_id, sid),
            )
        for p in put:
            db.execute(
                "INSERT OR REPLACE INTO posts (feed_id, "
                + ", ".join(_CACHE_COLS)
                + ") VALUES (?"
                + ", ?" * len(_CACHE_COLS)
                + ")",
                (
                    feed_id,
                    p["sid"],
                    int(p["seq"]),
                    int(p["rev"]),
                    1 if p["pinned"] else 0,
                    int(p["pa"]),
                    int(p["ea"]),
                    p["smid"],
                    p["sik"],
                    p["sender"],
                    p["text"],
                    json.dumps(p["att"], separators=(",", ":")),
                ),
            )
        if cursor is not None:
            cur = db.execute(
                "SELECT cursor FROM cursors WHERE feed_id = ?",
                (feed_id,),
            ).fetchone()
            if cur is None or cursor > int(cur[0]):
                db.execute(
                    "INSERT OR REPLACE INTO cursors (feed_id, cursor) VALUES (?, ?)",
                    (feed_id, int(cursor)),
                )


def _cache_drop() -> None:
    """Delete the feed cache (this device left or changed channel)."""
    base = _cache_path()
    for p in (base, base.with_name(base.name + "-journal")):
        try:
            p.unlink()
        except OSError:
            pass


def _cached_post(post: dict, row: dict) -> dict:
    """The cache's form of a verified post plus the relay row that listed it."""
    return {
        "sid": post["sid"],
        "rev": int(post["rev"]),
        "seq": int(row.get("seq") or 0),
        "pinned": bool(row.get("pinned")),
        "pa": int(post["pa"]),
        "ea": int(post["ea"]),
        "smid": post["smid"],
        "sik": post["sik"],
        "sender": post["sender"],
        "text": post["text"],
        "att": list(post["att"]),
    }


def _sync_rows(
    feed: Feed,
    relay: dict,
    auth_key: bytes,
    feed_key: bytes,
    rows: list,
    cursor: int,
    held: dict[str, dict],
) -> tuple[list[dict], list[str], int, bool]:
    """Turn a page of relay rows into one cache step.

    `held` is what the device has now (slot id -> cached post). Returns
    (put, remove, cursor, complete). A deleted row removes its post. A row
    whose revision the device already holds is a pin change: no download. Any
    other row is fetched, verified and decrypted. A post that is gone by the
    time it is fetched, or that fails verification, is skipped for good.
    `complete` is False when a download failed for a reason that may pass: the
    step then stops BEFORE that row, so the cursor never moves beyond a post
    the device does not have, and the next sync starts there again.

    NomnomAuthError and NomnomRateLimited propagate: retrying cannot help.
    """
    put: dict[str, dict] = {}
    remove: set[str] = set()
    refreshed = False
    complete = True
    for row in rows:
        sid = row.get("post_id")
        seq = int(row.get("seq") or 0)
        if not sid or seq <= cursor:
            continue
        if row.get("deleted"):
            put.pop(sid, None)
            remove.add(sid)
            cursor = seq
            continue
        rev = int(row.get("rev") or 1)
        have = put.get(sid) or (None if sid in remove else held.get(sid))
        if have is not None and have["rev"] == rev:
            put[sid] = {**have, "pinned": bool(row.get("pinned")), "seq": seq}
            cursor = seq
            continue
        try:
            post = _fetch_post(
                feed=feed,
                relay=relay,
                auth_key=auth_key,
                feed_key=feed_key,
                post_id=sid,
                rev=rev,
            )
            if post is not None and post["sender"] == "(unknown)" and not refreshed:
                # Written by a device that joined after the roster was cached.
                refreshed = True
                if _refresh_roster(feed, relay, auth_key) is not None:
                    post["sender"] = _post_sender_name(feed, post)
        except (NomnomAuthError, NomnomRateLimited):
            raise
        except NomnomTransportError:
            complete = False
            break
        except NomnomError:
            cursor = seq  # tampered or spoofed: never going to open
            continue
        if post is not None:
            remove.discard(sid)
            put[sid] = _cached_post(post, row)
        cursor = seq
    return list(put.values()), sorted(remove), cursor, complete


def _feed_sync(
    feed: Feed, db, posts: dict[str, dict], cursor: int, *, wait_ms: int = 0
) -> tuple[int, bool]:
    """Bring `posts` (and the cache behind it) up to date with the relay.

    Asks for changes after `cursor` until the relay has no more. Mutates
    `posts` in place. Returns (cursor, complete); see `_sync_rows` for what an
    incomplete sync means. Raises NomnomError if the relay cannot be reached.
    With `wait_ms`, the first request waits that long for something to change
    (for `feed --watch`).
    """
    relay, auth_key, feed_key = _feed_ctx(feed)
    if _refresh_roster(feed, relay, auth_key) is not None:
        _persist_members_cache(feed)
    while True:
        rows = _relay_list_posts(relay, feed.feed_id, auth_key, since_seq=cursor, wait_ms=wait_ms)
        wait_ms = 0
        if not rows:
            return cursor, True
        put, remove, new_cursor, complete = _sync_rows(
            feed,
            relay,
            auth_key,
            feed_key,
            rows,
            cursor,
            posts,
        )
        _cache_apply(db, feed.feed_id, put=put, remove=remove, cursor=new_cursor)
        for sid in remove:
            posts.pop(sid, None)
        for p in put:
            posts[p["sid"]] = p
        if not complete or new_cursor == cursor:
            return new_cursor, complete
        cursor = new_cursor
