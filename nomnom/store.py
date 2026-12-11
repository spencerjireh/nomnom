"""Local state: device identity, known devices and the channel config."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import socket
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .ed25519 import (
    ed25519_keypair,
)
from .tui.state import (
    _in_tui,
)

# ----- identity + known-peer (pin) store -----


def _nomnom_config_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME")
    root = Path(base) if base else Path.home() / ".config"
    d = root / "nomnom"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _load_identity() -> dict:
    """Return this machine's identity, creating/upgrading it on first use.

    Identity holds:
      - device_id, name
      - sig_priv / sig_pub: Ed25519 seed + public key (hex), used to sign
        outgoing feed posts so receivers can verify a post under the URL-token
        crypto came from this machine and not from another URL holder.
    """
    path = _nomnom_config_dir() / "identity.json"
    ident: dict = {}
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            ident = loaded
    except (OSError, json.JSONDecodeError):
        pass
    changed = False
    if not ident.get("device_id"):
        ident["device_id"] = secrets.token_hex(8)
        changed = True
    if not ident.get("name"):
        ident["name"] = socket.gethostname() or "nomnom"
        changed = True
    if not ident.get("sig_priv") or not ident.get("sig_pub"):
        seed, pub = ed25519_keypair()
        ident["sig_priv"] = seed.hex()
        ident["sig_pub"] = pub.hex()
        changed = True
    if changed:
        try:
            _atomic_write_text(path, json.dumps(ident))
        except OSError as e:
            # A fresh signing key that never reaches disk means peers will see
            # a new identity next run — warn rather than
            # fail silently. (TUI redirects stderr, so this only shows in CLI.)
            sys.stderr.write(f"warning: could not persist identity: {e}\n")
    return ident


_KNOWN_PEERS_SCHEMA = 2


def _known_peers_path() -> Path:
    return _nomnom_config_dir() / "known_peers.json"


def _atomic_write_text(path: Path, content: str, *, mode: int = 0o600) -> None:
    """Write `content` to `path` atomically.

    Uses `tempfile.mkstemp` so concurrent writers each get a unique tmpfile
    (a fixed `*.tmp` name lets two processes race on unlink/open and clobber
    each other's update). The tmpfile is created in the destination dir so
    `os.replace` is a same-filesystem rename. `os.fchmod` enforces `mode`
    immediately; the umask window is closed before any content lands.
    """
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
            # Flush to disk before the rename so a crash can't leave a
            # truncated identity/peer-pin store (the whole point of the helper
            # is durability, not just atomicity of the name swap).
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    os.replace(tmp, path)


def _save_known_peers(peers: dict) -> None:
    """Write the peer dict wrapped with the current schema version."""
    body = {"version": _KNOWN_PEERS_SCHEMA, "peers": peers}
    _atomic_write_text(_known_peers_path(), json.dumps(body, indent=2))


def _migrate_known_peers_v2(legacy: dict) -> dict:
    """Wrap a v1 flat-dict pin store in the v2 envelope.

    Pre-feed-v2 the pin store was a flat {device_id: record} dict; the v2
    wrapper adds a `version` envelope. Records are preserved verbatim so a
    feeds-v2 client still recognizes identities pinned by older releases.
    """
    peers = {pid: rec for pid, rec in legacy.items() if isinstance(rec, dict)}
    try:
        _save_known_peers(peers)
    except OSError:
        pass
    if not _in_tui():
        sys.stderr.write(
            f"nomnom: migrated {len(peers)} pinned peer(s) to schema v2.\n",
        )
    return peers


def _load_known_peers() -> dict:
    try:
        data = json.loads(_known_peers_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict):
        return {}
    if data.get("version") == _KNOWN_PEERS_SCHEMA and isinstance(data.get("peers"), dict):
        return data["peers"]
    # v1: flat {device_id: record} dict. Rewrap, don't wipe.
    return _migrate_known_peers_v2(data)


def _peer_matches(pid: str, rec: object, needle: str) -> bool:
    """True if non-empty `needle` matches a peer's device id, name, or nickname."""
    if not needle:
        return False
    if needle == pid:
        return True
    if not isinstance(rec, dict):
        return False
    return needle in (rec.get("name", ""), rec.get("nickname", ""))


def _forget_peer(needle: str) -> list:
    """Drop pins matching `needle` (a device id, name, or nickname). Returns dropped names."""
    peers = _load_known_peers()
    dropped = []
    for dev_id in list(peers.keys()):
        rec = peers[dev_id]
        if _peer_matches(dev_id, rec, needle):
            name = rec.get("name", "") if isinstance(rec, dict) else ""
            nickname = rec.get("nickname", "") if isinstance(rec, dict) else ""
            dropped.append(nickname or name or dev_id)
            del peers[dev_id]
    if dropped:
        _save_known_peers(peers)
    return dropped


def _resolve_peer(needle: str) -> list:
    """Find pinned peers matching `needle`. Returns list of (device_id, record).

    Matches against device_id, name, and nickname. Returns [] if no match,
    [(pid, rec)] if exactly one, or all matches when ambiguous.
    """
    matches = []
    for pid, rec in _load_known_peers().items():
        if not isinstance(rec, dict):
            continue
        if _peer_matches(pid, rec, needle):
            matches.append((pid, rec))
    return matches


def _set_peer_nickname(needle: str, nickname: str | None) -> tuple[str, str] | None:
    """Set or clear nickname. Returns (device_id, new_nickname) or None if no match."""
    peers = _load_known_peers()
    target = None
    for pid, rec in peers.items():
        if not isinstance(rec, dict):
            continue
        if _peer_matches(pid, rec, needle):
            target = pid
            break
    if target is None:
        return None
    rec = peers[target]
    if not isinstance(rec, dict):
        return None
    if nickname:
        rec["nickname"] = nickname
    else:
        rec.pop("nickname", None)
    peers[target] = rec
    _save_known_peers(peers)
    return target, nickname or ""


# ---------- fingerprint helper ----------


def _ik_fingerprint(ik_hex: str) -> str:
    """Short, readable fingerprint of an identity public key for display."""
    try:
        # `format(pub, "x")` drops a leading zero nibble, so the hex can be
        # odd-length; pad before decoding (bytes.fromhex rejects odd lengths).
        raw = bytes.fromhex(ik_hex if len(ik_hex) % 2 == 0 else "0" + ik_hex)
    except (ValueError, TypeError):
        return "?"  # display-only sentinel; never compared against a real fingerprint
    d = hashlib.sha256(raw).hexdigest()[:16]
    return ":".join(d[i : i + 4] for i in range(0, 16, 4))


# ----- device pins (keyed by Ed25519 sig_pub) -----
#
# Posts are signed by the sending device's Ed25519 identity key. A channel is
# one person's own devices, all of which hold the channel password, so a newly
# seen device is pinned silently: there is no trust prompt. The pin is a record
# of which identities this device has seen (`nomnom peers`), and the roster
# cache is what a post's signing key is checked against. The synthetic peer id
# is `feed-<sig_pub16>` so these don't collide with any legacy DH pins on disk.


def _feed_peer_id(sig_pub_hex: str) -> str:
    return f"feed-{sig_pub_hex[:16]}"


def _find_pinned_sig(sig_pub_hex: str) -> tuple[str, dict] | None:
    """Return (peer_id, record) for an existing global pin on this sig_pub."""
    if not sig_pub_hex:
        return None
    for pid, rec in _load_known_peers().items():
        if isinstance(rec, dict) and rec.get("sig_pub") == sig_pub_hex:
            return pid, rec
    return None


def _save_feed_pin(sig_pub_hex: str, name: str) -> None:
    """Pin (or refresh) a feed member's Ed25519 identity globally."""
    peers = _load_known_peers()
    existing = _find_pinned_sig(sig_pub_hex)
    if existing is not None:
        pid, rec = existing
        rec["name"] = name
        peers[pid] = rec
    else:
        pid = _feed_peer_id(sig_pub_hex)
        peers[pid] = {
            "name": name,
            "sig_pub": sig_pub_hex,
            "first_seen": int(time.time()),
        }
    _save_known_peers(peers)


def _pin_feed_member(card: dict) -> bool:
    """Pin a channel member's identity if it is new. True iff the card carries
    an identity at all. The card looks like {member_id, identity_pubkey, name}.
    """
    sig_pub = card.get("identity_pubkey")
    name = card.get("name") or "(no name)"
    if not isinstance(sig_pub, str) or not sig_pub:
        return False
    if _find_pinned_sig(sig_pub) is None:
        _save_feed_pin(sig_pub, name)
    return True


# ---------- feeds.json local store ----------
#
# Local persistence of joined feeds. One small file at ~/.config/nomnom/feeds.json
# holds the one channel this device is on: the relay it lives on, the keys
# derived from the channel password (never the password itself), the member id
# this device uses inside it, a roster cache, and the highest post seq
# processed so far (for resume).
#
# Schema:
#   {
#     "version": 3,
#     "default": "<nickname>" | null,
#     "feeds": [Feed.to_dict(), ...]
#   }
#
# Version 2 switched the cursor from a unix timestamp (`last_post_ts`) to the
# relay's monotonic `seq` (`last_seq`) and dropped `expires_at`. A v1 file is
# ignored on load (read as "no channel"): its feed no longer exists on the
# rewritten relay, and "run `nomnom init` / `nomnom join`" is the right prompt.
#
# Version 3 replaced the URL-token credential (`feed_token`, `url`) with keys
# derived from a channel password (`relay_url`, `auth_key`, `feed_key`). A v2
# file is ignored the same way: its channel cannot be reached any more.

_FEEDS_CONFIG_SCHEMA = 3

# nomnom has exactly one "channel": a single feed shared across all of a user's
# own devices. It's stored as the lone entry in feeds.json under this fixed
# name. The relay keeps it, and every post in it, until they are deleted.
_CHANNEL_NAME = "channel"


_SEEN_SLOTS_MAX = 2000


@dataclass
class Feed:
    """The channel this device is on.

    `auth_key` and `feed_key` are hex. They are what the channel password
    derives to (see `_derive_channel`); the password itself is never stored.
    `relay_url` is kept whole (scheme and port included) so a local dev relay
    works, and `allow_private` records the user's opt-in to a private address
    so a joined device does not need relay.json to keep talking to it.
    """

    name: str
    feed_id: str
    relay_url: str
    auth_key: str
    feed_key: str
    joined_at: int
    member_id: str
    members_cache: list[dict] = field(default_factory=list)
    last_seq: int = 0
    allow_private: bool = False
    # Slot ids `receive` has already handled (newest last, bounded). The relay
    # re-lists a post whenever it is edited or pinned; this is what stops its
    # files being saved a second time.
    seen_slots: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> Feed:
        if not isinstance(d, dict):
            raise ValueError("feed entry is not a JSON object")
        try:
            feed = cls(
                name=str(d["name"]),
                feed_id=str(d["feed_id"]),
                relay_url=str(d["relay_url"]),
                auth_key=str(d["auth_key"]),
                feed_key=str(d["feed_key"]),
                joined_at=int(d["joined_at"]),
                member_id=str(d["member_id"]),
                members_cache=list(d.get("members_cache", [])),
                last_seq=int(d.get("last_seq", 0)),
                allow_private=d.get("allow_private") is True,
                seen_slots=[x for x in d.get("seen_slots", []) if isinstance(x, str)][
                    -_SEEN_SLOTS_MAX:
                ],
            )
            for key in (feed.auth_key, feed.feed_key):
                if len(bytes.fromhex(key)) != 32:
                    raise ValueError("key is not 32 bytes of hex")
        except (KeyError, TypeError, ValueError) as e:
            raise ValueError(f"feed entry missing/invalid field: {e}") from e
        return feed


def _feed_ctx(feed: Feed) -> tuple[dict, bytes, bytes]:
    """(relay, auth_key, feed_key) for talking to `feed`'s channel.

    `relay` is the dict the HTTP helpers take. The two keys do different jobs
    and must not be swapped: `auth_key` signs requests to the relay, `feed_key`
    seals and opens posts."""
    relay: dict = {"url": feed.relay_url}
    if feed.allow_private:
        relay["allow_private"] = True
    return relay, bytes.fromhex(feed.auth_key), bytes.fromhex(feed.feed_key)


def _feeds_config_path() -> Path:
    return _nomnom_config_dir() / "feeds.json"


def _empty_feeds_config() -> dict:
    return {"version": _FEEDS_CONFIG_SCHEMA, "default": None, "feeds": []}


def _load_feeds_config() -> dict:
    """Return the current feeds config; empty config on missing/malformed file."""
    path = _feeds_config_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return _empty_feeds_config()
    if not isinstance(data, dict):
        return _empty_feeds_config()
    if data.get("version") != _FEEDS_CONFIG_SCHEMA:
        return _empty_feeds_config()
    raw = data.get("feeds")
    raw_feeds = raw if isinstance(raw, list) else []
    feeds: list[Feed] = []
    for entry in raw_feeds:
        try:
            feeds.append(Feed.from_dict(entry))
        except ValueError:
            continue
    default = data.get("default")
    if not isinstance(default, str):
        default = None
    # Default must point at an existing feed; otherwise drop it.
    if default is not None and not any(f.name == default for f in feeds):
        default = None
    return {
        "version": _FEEDS_CONFIG_SCHEMA,
        "default": default,
        "feeds": feeds,
    }


def _save_feeds_config(config: dict) -> None:
    """Write the feeds config atomically. Accepts the shape returned by _load."""
    feeds = config.get("feeds") or []
    body = {
        "version": _FEEDS_CONFIG_SCHEMA,
        "default": config.get("default"),
        "feeds": [f.to_dict() if isinstance(f, Feed) else f for f in feeds],
    }
    _atomic_write_text(_feeds_config_path(), json.dumps(body, indent=2))


def _find_feed(config: dict, nickname: str) -> Feed | None:
    """Return the Feed with the given nickname, or None."""
    for f in config.get("feeds") or []:
        if isinstance(f, Feed) and f.name == nickname:
            return f
    return None


def _default_feed(config: dict) -> Feed | None:
    """Return the configured default feed, or None.

    Legacy: the single-channel model uses `feeds[0]` via `_the_channel`; the
    `default` field and this helper are retained for back-compat with configs
    written by the old multi-feed code."""
    name = config.get("default")
    if not isinstance(name, str):
        return None
    return _find_feed(config, name)


def _add_or_replace_feed(config: dict, feed: Feed) -> dict:
    """Insert `feed` into config (replacing any existing entry with the same name).

    If this is the first feed, mark it as the default. Returns the updated
    config dict (mutated in place for convenience).
    """
    feeds = config.get("feeds") or []
    feeds = [f for f in feeds if not (isinstance(f, Feed) and f.name == feed.name)]
    feeds.append(feed)
    config["feeds"] = feeds
    if not config.get("default") and len(feeds) == 1:
        config["default"] = feed.name
    return config


def _persist_members_cache(feed: Feed) -> None:
    """Write feed.members_cache through to the stored copy in feeds.json."""
    cfg = _load_feeds_config()
    existing = _find_feed(cfg, feed.name)
    if existing is not None:
        existing.members_cache = feed.members_cache
        existing.seen_slots = feed.seen_slots
        _save_feeds_config(cfg)
