"""Publish posts and receive them."""

from __future__ import annotations

import hashlib
import os
import secrets
import sys
from typing import Any

from .crypto import (
    _FEED_HEADER_LEN,
    _POST_MAX_ATTACHMENTS,
    blob_open,
    blob_seal,
    feed_open,
    feed_seal,
)
from .errors import (
    NomnomError,
)
from .relay import (
    _RELAY_MAX_BODY,
    _relay_get_blob,
    _relay_get_post,
    _relay_list_members,
    _relay_put_blob,
    _relay_put_post,
    _the_channel,
)
from .store import (
    Feed,
    _feed_ctx,
    _load_identity,
    _persist_members_cache,
    _pin_feed_member,
)


def _no_channel_hint() -> str:
    return "no channel yet. run `nomnom init` (first device) or `nomnom join` (other devices)."


def _resolve_target_feed() -> Feed | None:
    """Return the channel for send/receive, printing a friendly error on miss."""
    feed = _the_channel()
    if feed is None:
        sys.stderr.write(f"error: {_no_channel_hint()}\n")
    return feed


def _refresh_roster(
    feed: Feed,
    relay: dict,
    auth_key: bytes,
) -> list[dict] | None:
    """Fetch the live roster and silently pin any newly-seen device.

    Returns the fresh roster on success, None if the relay errored. Updates
    `feed.members_cache` in place but does NOT persist — the caller decides
    when to write feeds.json.
    """
    try:
        resp = _relay_list_members(relay, feed.feed_id, auth_key)
    except NomnomError as e:
        sys.stderr.write(f"error: {e}\n")
        return None
    roster = resp.get("members") or []
    for m in roster:
        if isinstance(m, dict) and m.get("member_id") != feed.member_id:
            _pin_feed_member(m)
    feed.members_cache = roster
    return roster


def _guess_mime(filename: str) -> str:
    import mimetypes

    return mimetypes.guess_type(filename)[0] or "application/octet-stream"


def _feed_post(
    target: Feed,
    text: str,
    files: list[tuple[str, bytes]],
) -> tuple[str, int]:
    """Publish one post (markdown text and/or attached files) to the channel.

    Attachments are sealed and uploaded first, then the post that names them,
    so no device ever sees a post pointing at a file that is not there yet.
    Returns (post_id, number of other devices on the channel). Raises
    NomnomError on bad input or a relay failure; a failure part-way leaves
    only unreferenced attachments, which the relay collects after a day.
    """
    if not text and not files:
        raise NomnomError("nothing to post.")
    if len(files) > _POST_MAX_ATTACHMENTS:
        raise NomnomError(
            f"too many attachments ({len(files)}; limit {_POST_MAX_ATTACHMENTS}).",
        )
    for name, data in files:
        if len(data) + _FEED_HEADER_LEN > _RELAY_MAX_BODY:
            raise NomnomError(
                f"{name!r} is too large for relay ({len(data)} bytes; limit {_RELAY_MAX_BODY}).",
            )
    relay, auth_key, feed_key = _feed_ctx(target)

    # Always-fresh roster on send: accurate member counts, new devices pinned.
    roster = _refresh_roster(target, relay, auth_key)
    if roster is None:
        raise NomnomError("could not refresh feed roster.")
    others = [m for m in roster if m.get("member_id") != target.member_id]

    ident = _load_identity()
    post_id = secrets.token_urlsafe(12)
    attachments = []
    for name, data in files:
        att: dict[str, Any] = {
            "bid": secrets.token_urlsafe(9),
            "fn": _safe_filename(name),
            "fs": len(data),
            "ch": hashlib.sha256(data).hexdigest(),
            "mime": _guess_mime(name),
        }
        _relay_put_blob(
            relay,
            target.feed_id,
            auth_key,
            post_id,
            att["bid"],
            blob_seal(feed_key=feed_key, data=data),
        )
        attachments.append(att)
    try:
        blob = feed_seal(
            feed_key=feed_key,
            feed_id=target.feed_id,
            post_id=post_id,
            sender_member_id=target.member_id,
            sender_sig_priv_hex=ident["sig_priv"],
            sender_sig_pub_hex=ident["sig_pub"],
            text=text,
            attachments=attachments,
        )
    except ValueError as e:
        raise NomnomError(str(e)) from e
    _relay_put_post(relay, target.feed_id, auth_key, post_id, blob)
    # Persist the roster refresh.
    _persist_members_cache(target)
    return post_id, len(others)


def _feed_send_bytes(
    target: Feed,
    data: bytes,
    filename: str,
) -> list[str]:
    """Send `data` to the channel as a post with one attachment. Returns
    status lines. Raises NomnomError on oversize input or a relay failure."""
    _post_id, others = _feed_post(target, "", [(filename, data)])
    lines: list[str] = []
    if not others:
        lines.append(
            "warning: your channel has no other devices yet; the file will "
            "wait until one joins with `nomnom join`.",
        )
    lines.append(
        f"sent {filename!r} ({len(data)} bytes) to your channel ({others} device(s)).",
    )
    return lines


def _has_send_target() -> bool:
    """True when a channel is configured (so SEND is a usable destination)."""
    try:
        return _the_channel() is not None
    except Exception:
        return False


def _emit_to_feed(data: bytes, filename: str) -> tuple[int, list[str]]:
    """Broadcast already-rendered bytes to the channel. (rc, status lines).

    The SEND destination for bundle/commit/pr/item routes here. Targets the
    single channel. Never raises.
    """
    target = _the_channel()
    if target is None:
        return 1, [_no_channel_hint()]
    try:
        return 0, _feed_send_bytes(target, data, _safe_filename(filename))
    except NomnomError as e:
        return 1, [f"send failed: {e}"]


def _safe_filename(name: str) -> str:
    """Strip directory components from a filename; refuse path-escape attempts."""
    base = os.path.basename(name)
    if not base or base in (".", "..") or "/" in base or "\\" in base:
        raise NomnomError(f"refusing unsafe filename: {name!r}")
    return base


def _post_sender_name(feed: Feed, post: dict) -> str:
    """Name the device that signed `post`, from the cached roster.

    Raises NomnomError if the roster knows that member under a different
    identity key: the post is then not from the device it claims."""
    for m in feed.members_cache or []:
        if m.get("member_id") == post["smid"]:
            if m.get("identity_pubkey") and m.get("identity_pubkey") != post["sik"]:
                raise NomnomError(
                    f"feed post sender {post['smid']!r} identity key changed "
                    "from roster cache (possible spoof or rotation); "
                    "re-fetch roster",
                )
            return m.get("name") or "(unknown)"
    return "(unknown)"


def _fetch_post(
    *,
    feed: Feed,
    relay: dict,
    auth_key: bytes,
    feed_key: bytes,
    post_id: str,
    rev: int = 1,
) -> dict | None:
    """Fetch and verify one post. None if it is gone from the relay.

    Raises NomnomError on tamper / signature failure / spoofed sender, and
    NomnomTransportError on a transient fetch failure."""
    raw = _relay_get_post(relay, feed.feed_id, auth_key, post_id, rev)
    if raw is None:
        return None
    try:
        post = feed_open(
            feed_key=feed_key,
            feed_id=feed.feed_id,
            blob=raw,
            expect_post_id=post_id,
            expect_rev=rev,
        )
    except ValueError as e:
        raise NomnomError(f"feed post rejected: {e}") from e
    post["sender"] = _post_sender_name(feed, post)
    return post


def _fetch_attachment(
    *,
    feed: Feed,
    relay: dict,
    auth_key: bytes,
    feed_key: bytes,
    post_id: str,
    attachment: dict,
) -> bytes | None:
    """Fetch, decrypt and verify one attachment of a verified post."""
    raw = _relay_get_blob(relay, feed.feed_id, auth_key, post_id, attachment["bid"])
    if raw is None:
        return None
    try:
        return blob_open(feed_key=feed_key, blob=raw, attachment=attachment)
    except ValueError as e:
        raise NomnomError(f"feed attachment rejected: {e}") from e
