"""Publish posts and receive them."""

from __future__ import annotations

import hashlib
import os
import secrets
import sys
from pathlib import Path
from typing import Any

from .crypto import (
    _FEED_HEADER_LEN,
    _POST_MAX_ATTACHMENTS,
    _pick_decrypted_path,
    blob_open,
    blob_seal,
    feed_open,
    feed_seal,
)
from .errors import (
    NomnomAuthError,
    NomnomError,
    NomnomRateLimited,
    NomnomTransportError,
)
from .relay import (
    _RELAY_DEFAULT_WAIT_MS,
    _RELAY_MAX_BODY,
    _relay_get_blob,
    _relay_get_feed_slot,
    _relay_list_feed_slots,
    _relay_list_members,
    _relay_put_blob,
    _relay_put_feed_slot,
    _the_channel,
)
from .store import (
    _SEEN_SLOTS_MAX,
    Feed,
    _feed_ctx,
    _find_feed,
    _load_feeds_config,
    _load_identity,
    _persist_members_cache,
    _pin_feed_member,
    _save_feeds_config,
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
    Returns (slot_id, number of other devices on the channel). Raises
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
    slot_id = secrets.token_urlsafe(12)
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
            slot_id,
            att["bid"],
            blob_seal(feed_key=feed_key, data=data),
        )
        attachments.append(att)
    try:
        blob = feed_seal(
            feed_key=feed_key,
            feed_id=target.feed_id,
            slot_id=slot_id,
            sender_member_id=target.member_id,
            sender_sig_priv_hex=ident["sig_priv"],
            sender_sig_pub_hex=ident["sig_pub"],
            text=text,
            attachments=attachments,
        )
    except ValueError as e:
        raise NomnomError(str(e)) from e
    _relay_put_feed_slot(relay, target.feed_id, auth_key, slot_id, blob)
    _mark_seen(target, slot_id)
    # Persist the roster refresh and the seen mark.
    _persist_members_cache(target)
    return slot_id, len(others)


def _feed_send_bytes(
    target: Feed,
    data: bytes,
    filename: str,
) -> list[str]:
    """Send `data` to the channel as a post with one attachment. Returns
    status lines. Raises NomnomError on oversize input or a relay failure."""
    _slot_id, others = _feed_post(target, "", [(filename, data)])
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


def cmd_send(path: str) -> int:
    """Broadcast a file to every other device on your channel."""
    p = Path(path).expanduser()
    if not p.is_file():
        sys.stderr.write(f"error: not a file: {p}\n")
        return 1
    try:
        size = p.stat().st_size
    except OSError as e:
        sys.stderr.write(f"error: cannot stat {p}: {e}\n")
        return 1
    if size > _RELAY_MAX_BODY:
        sys.stderr.write(
            f"error: file too large for relay ({size} bytes; limit {_RELAY_MAX_BODY}).\n",
        )
        return 1
    try:
        data = p.read_bytes()
    except OSError as e:
        sys.stderr.write(f"error: cannot read {p}: {e}\n")
        return 1

    target = _resolve_target_feed()
    if target is None:
        return 1
    # NomnomError propagates to the dispatcher, which prints + returns 1.
    lines = _feed_send_bytes(target, data, p.name)
    for ln in lines:
        sys.stderr.write(ln + "\n")
    return 0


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
    slot_id: str,
    rev: int = 1,
) -> dict | None:
    """Fetch and verify one post. None if it is gone from the relay.

    Raises NomnomError on tamper / signature failure / spoofed sender, and
    NomnomTransportError on a transient fetch failure."""
    raw = _relay_get_feed_slot(relay, feed.feed_id, auth_key, slot_id, rev)
    if raw is None:
        return None
    try:
        post = feed_open(
            feed_key=feed_key,
            feed_id=feed.feed_id,
            blob=raw,
            expect_slot_id=slot_id,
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
    slot_id: str,
    attachment: dict,
) -> bytes | None:
    """Fetch, decrypt and verify one attachment of a verified post."""
    raw = _relay_get_blob(relay, feed.feed_id, auth_key, slot_id, attachment["bid"])
    if raw is None:
        return None
    try:
        return blob_open(feed_key=feed_key, blob=raw, attachment=attachment)
    except ValueError as e:
        raise NomnomError(f"feed attachment rejected: {e}") from e


def _receive_one_post(
    *,
    feed: Feed,
    relay: dict,
    auth_key: bytes,
    feed_key: bytes,
    slot_id: str,
    rev: int = 1,
) -> dict | None:
    """Fetch and verify a single post and save its attachments to cwd.

    Returns {"sender", "text", "files": [(filename, bytes, out_path)]}, or
    None when the post is gone or is this device's own (nothing to write
    back). Raises NomnomError on tamper / signature failure / spoofed sender.
    """
    post = _fetch_post(
        feed=feed,
        relay=relay,
        auth_key=auth_key,
        feed_key=feed_key,
        slot_id=slot_id,
        rev=rev,
    )
    if post is None or post["smid"] == feed.member_id:
        return None
    files = []
    for att in post["att"]:
        data = _fetch_attachment(
            feed=feed,
            relay=relay,
            auth_key=auth_key,
            feed_key=feed_key,
            slot_id=slot_id,
            attachment=att,
        )
        if data is None:
            continue  # deleted between the post and this fetch
        out = _pick_decrypted_path(Path.cwd(), _safe_filename(att["fn"]))
        out.write_bytes(data)
        files.append((att["fn"], len(data), str(out)))
    return {"sender": post["sender"], "text": post["text"], "files": files}


def _receive_lines(res: dict) -> list[str]:
    """One human line per thing a received post brought."""
    lines = [
        f"received {fn!r} ({n} bytes) from {res['sender']} -> {out}" for fn, n, out in res["files"]
    ]
    if res["text"]:
        first = res["text"].strip().splitlines()[0] if res["text"].strip() else ""
        lines.append(f"note from {res['sender']}: {first}")
    return lines


def _receive_and_report(
    *,
    feed: Feed,
    relay: dict,
    auth_key: bytes,
    feed_key: bytes,
    slot_id: str,
    rev: int = 1,
) -> bool:
    """Fetch/verify/write one post and narrate to stderr. True iff something
    landed (a file was written or a note arrived). A note's full text goes to
    stdout so it can be piped.

    Shared by `cmd_receive` and the TUI's receive screen so tamper handling
    (raise -> warn + skip) stays identical between them.

    Propagates NomnomTransportError (a transient fetch failure) so the caller can
    leave its cursor put and retry; a permanent rejection (tamper/spoof) is warned
    and swallowed (returns False), which the caller treats as advance-safe.
    """
    try:
        res = _receive_one_post(
            feed=feed,
            relay=relay,
            auth_key=auth_key,
            feed_key=feed_key,
            slot_id=slot_id,
            rev=rev,
        )
    except (NomnomTransportError, NomnomAuthError, NomnomRateLimited):
        raise
    except NomnomError as e:
        sys.stderr.write(f"warning: {e}\n")
        return False
    if res is None:
        return False
    for line in _receive_lines(res):
        sys.stderr.write(line + "\n")
    sys.stderr.flush()
    if res["text"]:
        sys.stdout.write(res["text"] + ("" if res["text"].endswith("\n") else "\n"))
        sys.stdout.flush()
    return bool(res["files"] or res["text"])


def _receive_refresh_roster(feed: Feed, relay: dict, auth_key: bytes) -> None:
    """Refresh the roster (pinning new devices) and persist it onto `feed`."""
    roster = _refresh_roster(feed, relay, auth_key)
    if roster is not None:
        _persist_members_cache(feed)


def _new_posts(entries: list, last_seq: int):
    """Yield (seq, slot_id, rev, fresh) for the rows past the cursor, in relay
    order. `fresh` is False for a deleted post's tombstone.

    Shared by `cmd_receive` and the TUI's receive screen so the row shape
    and the at-or-below-cursor skip live in one place."""
    for entry in entries:
        slot_id = entry.get("slot_id")
        seq = int(entry.get("seq") or 0)
        if slot_id and seq > last_seq:
            yield seq, slot_id, int(entry.get("rev") or 1), not entry.get("deleted")


def _mark_seen(feed: Feed, slot_id: str) -> None:
    if slot_id not in feed.seen_slots:
        feed.seen_slots.append(slot_id)
        del feed.seen_slots[:-_SEEN_SLOTS_MAX]


def _receive_persist_seq(feed: Feed, last_seq: int) -> None:
    """Persist last_seq so a restart doesn't re-fetch already-seen posts."""
    cfg = _load_feeds_config()
    existing = _find_feed(cfg, feed.name)
    if existing is not None and (
        existing.last_seq != last_seq or existing.seen_slots != feed.seen_slots
    ):
        existing.last_seq = last_seq
        existing.seen_slots = feed.seen_slots
        _save_feeds_config(cfg)


def cmd_receive(*, once: bool = False) -> int:
    """Watch your channel for new files; write each to cwd.

    Long-polls the relay's post index from the persisted `seq` cursor (the
    Worker holds each request open for up to 30 s until a post lands). Each
    new post is decrypted, signature-verified, and written to disk (collisions
    auto-rename). Ctrl-C exits cleanly.
    """
    target = _resolve_target_feed()
    if target is None:
        return 1
    relay, auth_key, feed_key = _feed_ctx(target)

    received_any = False
    if not once:
        sys.stderr.write("watching for files (Ctrl-C to exit)...\n")
        sys.stderr.flush()

    last_seq = target.last_seq
    while True:
        # Roster refresh before each slot long-poll, so a device that joined
        # since the last one is known by the time its post is checked.
        _receive_refresh_roster(target, relay, auth_key)
        try:
            slots = _relay_list_feed_slots(
                relay,
                target.feed_id,
                auth_key,
                since_seq=last_seq,
                wait_ms=_RELAY_DEFAULT_WAIT_MS,
            )
        except KeyboardInterrupt:
            sys.stderr.write("\n")
            return 0 if received_any else 130
        except NomnomError as e:
            sys.stderr.write(f"error: {e}\n")
            return 1
        if not slots:
            if once:
                sys.stderr.write("no transfer (waited 30s)\n")
                return 0 if received_any else 1
            continue
        for seq, slot_id, rev, fresh in _new_posts(slots, last_seq):
            # A row comes round again when its post is edited or pinned; only
            # its first sighting is a delivery.
            wanted = fresh and slot_id not in target.seen_slots
            try:
                landed = wanted and _receive_and_report(
                    feed=target,
                    relay=relay,
                    auth_key=auth_key,
                    feed_key=feed_key,
                    slot_id=slot_id,
                    rev=rev,
                )
            except NomnomTransportError as e:
                # Transport hiccup fetching this slot — leave the cursor put and
                # stop consuming this batch, so the next long-poll re-lists it
                # instead of a later entry advancing past it forever.
                sys.stderr.write(f"warning: {e}\n")
                break
            if landed:
                received_any = True
            if fresh:
                _mark_seen(target, slot_id)
            last_seq = seq
            _receive_persist_seq(target, last_seq)
            if once and landed:
                return 0
