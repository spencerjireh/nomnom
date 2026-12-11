"""Feed actions and formatting shared by the CLI and the TUI."""

from __future__ import annotations

import time
from datetime import datetime
from pathlib import Path

from .bundler.scan import (
    _fmt_size,
)
from .crypto import (
    _pick_decrypted_path,
    feed_seal,
)
from .errors import (
    NomnomError,
)
from .posting import (
    _fetch_attachment,
    _safe_filename,
)
from .relay import (
    _relay_delete_post,
    _relay_put_post,
    _relay_set_pinned,
)
from .store import (
    Feed,
    _feed_ctx,
    _load_identity,
)


def _feed_edit(feed: Feed, post: dict, text: str) -> None:
    """Replace a post's text, keeping its attachments and when it was posted.

    The new revision is signed by this device. The relay refuses it if the
    post was changed elsewhere first (NomnomError, "changed on another
    device")."""
    if not text and not post["att"]:
        raise NomnomError("a post needs text or a file. delete it instead.")
    relay, auth_key, feed_key = _feed_ctx(feed)
    ident = _load_identity()
    rev = int(post["rev"]) + 1
    try:
        blob = feed_seal(
            feed_key=feed_key,
            feed_id=feed.feed_id,
            post_id=post["sid"],
            sender_member_id=feed.member_id,
            sender_sig_priv_hex=ident["sig_priv"],
            sender_sig_pub_hex=ident["sig_pub"],
            text=text,
            attachments=post["att"],
            rev=rev,
            posted_at=int(post["pa"]),
            edited_at=max(int(time.time()), int(post["pa"])),
        )
    except ValueError as e:
        raise NomnomError(str(e)) from e
    _relay_put_post(relay, feed.feed_id, auth_key, post["sid"], blob, rev)


def _feed_set_pinned(feed: Feed, post: dict, pinned: bool) -> None:
    relay, auth_key, _ = _feed_ctx(feed)
    _relay_set_pinned(relay, feed.feed_id, auth_key, post["sid"], pinned)


def _feed_delete(feed: Feed, post: dict) -> None:
    """Delete a post and its attachments from the relay, for every device."""
    relay, auth_key, _ = _feed_ctx(feed)
    _relay_delete_post(relay, feed.feed_id, auth_key, post["sid"])


def _feed_save_attachments(feed: Feed, post: dict, dest: Path) -> list[Path]:
    """Download, verify and write a post's attachments into `dest`.

    Existing files are never overwritten (a numbered name is picked)."""
    relay, auth_key, feed_key = _feed_ctx(feed)
    saved: list[Path] = []
    for att in post["att"]:
        data = _fetch_attachment(
            feed=feed,
            relay=relay,
            auth_key=auth_key,
            feed_key=feed_key,
            post_id=post["sid"],
            attachment=att,
        )
        if data is None:
            raise NomnomError(f"{att['fn']!r} is no longer on the relay.")
        out = _pick_decrypted_path(dest, _safe_filename(att["fn"]))
        out.write_bytes(data)
        saved.append(out)
    return saved


def _feed_sorted(posts) -> list[dict]:
    """Pinned posts first, then newest first by when each was written.

    Posts written in the same second fall back to the relay's order."""
    return sorted(
        posts,
        key=lambda p: (not p["pinned"], -int(p["pa"]), -int(p["seq"]), p["sid"]),
    )


def _feed_filter(posts: list[dict], query: str) -> list[dict]:
    """Posts matching every word of `query` (case-insensitive): each word must
    appear in the text, a file name or the author's name. Same rule as the
    web app."""
    words = query.lower().split()
    if not words:
        return list(posts)
    out = []
    for p in posts:
        hay = "\n".join([p["text"], p["sender"], *(a["fn"] for a in p["att"])]).lower()
        if all(w in hay for w in words):
            out.append(p)
    return out


def _fmt_when(ts: int, now: float | None = None) -> str:
    """Local date and time; the year only when it is not this year."""
    t = datetime.fromtimestamp(ts)
    this_year = datetime.fromtimestamp(time.time() if now is None else now).year
    return t.strftime("%m-%d %H:%M" if t.year == this_year else "%Y-%m-%d %H:%M")


def _post_summary(post: dict) -> str:
    """One line standing for a post in a list: its first line of text, else
    its file names."""
    for line in post["text"].splitlines():
        if line.strip():
            first = line.strip()
            break
    else:
        first = ", ".join(a["fn"] for a in post["att"]) or "(empty)"
        return first
    if post["att"]:
        n = len(post["att"])
        first += f"  [{n} file{'' if n == 1 else 's'}]"
    return first


_SHORT_ID_LEN = 6


def _short_id(post_id: str) -> str:
    """The few characters of a post's id that `nomnom feed` prints and the
    edit / pin / delete / save commands accept. Leading dashes are dropped so
    the id never looks like a command-line option."""
    return post_id.lstrip("-")[:_SHORT_ID_LEN]


def _find_post(posts, ref: str) -> dict:
    """The one post whose id starts with `ref`. Raises NomnomError if there is
    none, or more than one."""
    ref = ref.strip().lstrip("-")
    if len(ref) < 4:
        raise NomnomError("give at least 4 characters of the post's id (see `nomnom feed`).")
    hits = [p for p in posts if p["sid"].lstrip("-").startswith(ref)]
    if not hits:
        raise NomnomError(f"no post has an id starting with {ref!r}. run `nomnom feed` for ids.")
    if len(hits) > 1:
        raise NomnomError(f"{len(hits)} posts have ids starting with {ref!r}. give more of it.")
    return hits[0]


def _iso(ts: int) -> str:
    """A timestamp as local ISO 8601 with its UTC offset."""
    return datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


def _post_record(post: dict, feed: Feed) -> dict:
    """A post as plain data, for `feed --json` and `export`."""
    return {
        "id": post["sid"],
        "author": post["sender"],
        "mine": post["smid"] == feed.member_id,
        "created": _iso(post["pa"]),
        "edited": _iso(post["ea"]) if post["ea"] else None,
        "pinned": bool(post["pinned"]),
        "text": post["text"],
        "attachments": [
            {"name": a["fn"], "size": a["fs"], "type": a.get("mime") or ""} for a in post["att"]
        ],
    }


def _post_lines(post: dict, feed: Feed, *, now: float | None = None) -> list[str]:
    """A post printed in full, for `nomnom feed`."""
    who = "you" if post["smid"] == feed.member_id else post["sender"]
    head = f"{_short_id(post['sid'])}  {_fmt_when(post['pa'], now)}  {who}"
    if post["ea"]:
        head += "  (edited)"
    if post["pinned"]:
        head += "  [pinned]"
    lines = [head]
    lines += ["  " + ln for ln in post["text"].splitlines()]
    lines += [f"  + {a['fn']} ({_fmt_size(a['fs'])})" for a in post["att"]]
    return lines
