"""Feed commands: feed, post, edit, pin, unpin, delete, save, export."""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from .cache import (
    _cache_load,
    _cache_open,
    _feed_sync,
)
from .errors import (
    NomnomAuthError,
    NomnomError,
    NomnomNotJoined,
    NomnomRateLimited,
)
from .feed import (
    _feed_delete,
    _feed_edit,
    _feed_filter,
    _feed_save_attachments,
    _feed_set_pinned,
    _feed_sorted,
    _find_post,
    _post_lines,
    _post_record,
    _post_summary,
    _short_id,
)
from .posting import (
    _feed_post,
    _fetch_attachment,
    _no_channel_hint,
    _safe_filename,
)
from .relay import (
    _RELAY_DEFAULT_WAIT_MS,
    _the_channel,
)
from .store import (
    Feed,
    _feed_ctx,
)

# How long `feed --watch` waits after the relay cannot be reached, doubling up
# to the last value.
_WATCH_BACKOFF = (5, 15, 60)


def _require_channel() -> Feed:
    feed = _the_channel()
    if feed is None:
        raise NomnomNotJoined(_no_channel_hint())
    return feed


class _Synced:
    """The channel's posts as this device holds them, synced on request.

    Opens the post cache, loads it, and (unless `offline`) brings it up to
    date. A relay that cannot be reached is a warning, not an error: reading
    works from the cache. Commands that change something pass `must_sync` so
    they never act on a stale copy."""

    def __init__(self, feed: Feed, *, offline: bool = False, must_sync: bool = False) -> None:
        self.feed = feed
        self.db = _cache_open()
        try:
            self.posts, self.cursor = _cache_load(self.db, feed.feed_id)
            if not offline:
                self.sync(must=must_sync)
        except BaseException:
            self.db.close()
            raise

    def sync(self, *, must: bool = False, wait_ms: int = 0) -> None:
        try:
            self.cursor, complete = _feed_sync(
                self.feed, self.db, self.posts, self.cursor, wait_ms=wait_ms
            )
        except (NomnomAuthError, NomnomRateLimited):
            raise
        except NomnomError as e:
            if must:
                raise
            sys.stderr.write(f"warning: {e}\nshowing the feed as last synced.\n")
            return
        if not complete:
            sys.stderr.write(
                "warning: some posts could not be downloaded; showing what this device has.\n"
            )

    def __enter__(self) -> _Synced:
        return self

    def __exit__(self, *exc: object) -> None:
        self.db.close()


def _print_posts(posts: list[dict], feed: Feed) -> None:
    out: list[str] = []
    for p in posts:
        out += _post_lines(p, feed) + [""]
    sys.stdout.write("\n".join(out))
    sys.stdout.flush()


def _watch(state: _Synced, save_to: Path | None) -> int:
    """Print posts as they arrive or change, until Ctrl-C."""
    feed = state.feed
    sys.stderr.write("watching your channel. ctrl-c to stop.\n")
    failures = 0
    while True:
        before = {sid: (p["rev"], p["pinned"]) for sid, p in state.posts.items()}
        try:
            state.sync(must=True, wait_ms=_RELAY_DEFAULT_WAIT_MS)
        except (NomnomAuthError, NomnomRateLimited):
            raise
        except NomnomError as e:
            wait = _WATCH_BACKOFF[min(failures, len(_WATCH_BACKOFF) - 1)]
            if failures == 0:
                sys.stderr.write(f"warning: {e}\nstill watching; will keep retrying.\n")
            failures += 1
            time.sleep(wait)
            continue
        if failures:
            sys.stderr.write("reconnected.\n")
            failures = 0
        for sid in before.keys() - state.posts.keys():
            sys.stdout.write(f"{_short_id(sid)}  deleted\n\n")
        changed = [
            p for p in state.posts.values() if before.get(p["sid"]) != (p["rev"], p["pinned"])
        ]
        changed.sort(key=lambda p: p["seq"])
        _print_posts(changed, feed)
        if save_to is None:
            continue
        for p in changed:
            if p["sid"] in before or p["smid"] == feed.member_id or not p["att"]:
                continue
            try:
                for path in _feed_save_attachments(feed, p, save_to):
                    sys.stderr.write(f"saved {path}\n")
            except NomnomError as e:
                sys.stderr.write(f"warning: could not save files of {_short_id(p['sid'])}: {e}\n")


def cmd_feed(args) -> int:
    """Print the channel's feed, newest first, after syncing it."""
    feed = _require_channel()
    save_to: Path | None = None
    if args.save_to is not None:
        if not args.watch:
            raise NomnomError("--save-to goes with --watch. for one post, use `nomnom save ID`.")
        save_to = Path(args.save_to).expanduser()
        if not save_to.is_dir():
            raise NomnomError(f"not a directory: {save_to}")
    with _Synced(feed, offline=args.offline) as state:
        matching = _feed_filter(_feed_sorted(state.posts.values()), " ".join(args.query))
        limit = len(matching) if args.all else max(1, args.limit)
        if args.json:
            json.dump([_post_record(p, feed) for p in matching[:limit]], sys.stdout, indent=2)
            sys.stdout.write("\n")
            return 0
        if matching:
            _print_posts(matching[:limit], feed)
            if len(matching) > limit:
                sys.stderr.write(
                    f"({len(matching) - limit} older not shown; -n N or --all for more)\n"
                )
        elif not args.watch:
            sys.stderr.write(
                "no posts match.\n"
                if state.posts
                else "no posts yet. write one with `nomnom post`.\n"
            )
        if args.watch:
            return _watch(state, save_to)
    return 0


def cmd_post(args) -> int:
    """Publish a note, files, or both as one post."""
    text = " ".join(args.text)
    if text == "-" or (not text and not args.attach and not sys.stdin.isatty()):
        text = sys.stdin.read()
    text = text.strip()
    files: list[tuple[str, bytes]] = []
    for raw in args.attach or []:
        p = Path(raw).expanduser()
        if not p.is_file():
            raise NomnomError(f"not a file: {p}")
        try:
            files.append((p.name, p.read_bytes()))
        except OSError as e:
            raise NomnomError(f"cannot read {p}: {e}") from e
    if not text and not files:
        raise NomnomError("nothing to post. give some text, pipe it in, or attach a file with -a.")
    feed = _require_channel()
    post_id, others = _feed_post(feed, text, files)
    sys.stderr.write(f"posted {_short_id(post_id)} to your channel ({others} other device(s)).\n")
    return 0


def _edit_in_editor(text: str) -> str | None:
    """Open `text` in $VISUAL / $EDITOR and return the result, or None if the
    editor failed or there is none to run."""
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR")
    if not editor:
        return None
    fd, name = tempfile.mkstemp(prefix="nomnom-", suffix=".md")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        if subprocess.call([*shlex.split(editor), name]) != 0:
            return None
        return Path(name).read_text(encoding="utf-8")
    finally:
        try:
            os.unlink(name)
        except OSError:
            pass


def cmd_edit(args) -> int:
    """Replace a post's text."""
    feed = _require_channel()
    with _Synced(feed, must_sync=True) as state:
        post = _find_post(state.posts.values(), args.id)
        text = " ".join(args.text)
        if text == "-" or (not text and not sys.stdin.isatty()):
            text = sys.stdin.read()
        elif not text:
            edited = _edit_in_editor(post["text"])
            if edited is None:
                raise NomnomError(
                    "give the new text after the id, pipe it in, or set $EDITOR to edit it there."
                )
            text = edited
        text = text.strip()
        if text == post["text"]:
            sys.stderr.write("no changes.\n")
            return 0
        _feed_edit(feed, post, text)
        state.sync()
    sys.stderr.write(f"edited {_short_id(post['sid'])}.\n")
    return 0


def _cmd_pin(args, pinned: bool) -> int:
    feed = _require_channel()
    with _Synced(feed, must_sync=True) as state:
        post = _find_post(state.posts.values(), args.id)
        word = "pinned" if pinned else "unpinned"
        if bool(post["pinned"]) == pinned:
            sys.stderr.write(f"{_short_id(post['sid'])} is already {word}.\n")
            return 0
        _feed_set_pinned(feed, post, pinned)
        state.sync()
    sys.stderr.write(f"{word} {_short_id(post['sid'])}.\n")
    return 0


def cmd_pin(args) -> int:
    """Pin a post to the top of the feed, on every device."""
    return _cmd_pin(args, True)


def cmd_unpin(args) -> int:
    return _cmd_pin(args, False)


def cmd_delete(args) -> int:
    """Delete a post, and its files, for every device."""
    feed = _require_channel()
    with _Synced(feed, must_sync=True) as state:
        post = _find_post(state.posts.values(), args.id)
        if not args.yes:
            if not sys.stdin.isatty():
                raise NomnomError("deleting is permanent. pass -y to confirm in a script.")
            sys.stderr.write(f"{_post_summary(post)}\n")
            try:
                ans = input("delete this post for every device? [y/N]: ").strip().lower()
            except EOFError:
                ans = ""
            if ans not in ("y", "yes"):
                sys.stderr.write("kept.\n")
                return 1
        _feed_delete(feed, post)
        state.sync()
    sys.stderr.write(f"deleted {_short_id(post['sid'])}.\n")
    return 0


def cmd_save(args) -> int:
    """Download a post's files."""
    feed = _require_channel()
    dest = Path(args.dir).expanduser()
    if not dest.is_dir():
        raise NomnomError(f"not a directory: {dest}")
    with _Synced(feed) as state:
        post = _find_post(state.posts.values(), args.id)
    if not post["att"]:
        raise NomnomError("that post has no files.")
    for path in _feed_save_attachments(feed, post, dest):
        sys.stdout.write(f"{path}\n")
    return 0


def _front_matter(record: dict, files: list[str]) -> str:
    lines = [
        "---",
        f"id: {record['id']}",
        f"author: {json.dumps(record['author'], ensure_ascii=False)}",
        f"created: {record['created']}",
    ]
    if record["edited"]:
        lines.append(f"edited: {record['edited']}")
    if record["pinned"]:
        lines.append("pinned: true")
    if files:
        lines.append("attachments:")
        lines += [f"  - {json.dumps(f, ensure_ascii=False)}" for f in files]
    lines.append("---")
    return "\n".join(lines) + "\n"


def cmd_export(args) -> int:
    """Write every post and file, decrypted, into a folder.

    One markdown file per post under `posts/`, named by date and id, and its
    files under `attachments/<id>/`. Running it again into the same folder
    updates changed posts and downloads only files that are missing."""
    feed = _require_channel()
    root = Path(args.dir).expanduser()
    posts_dir = root / "posts"
    posts_dir.mkdir(parents=True, exist_ok=True)
    with _Synced(feed, offline=args.offline) as state:
        posts = sorted(state.posts.values(), key=lambda p: (p["pa"], p["seq"]))
    relay, auth_key, feed_key = _feed_ctx(feed)
    files = missing = 0
    for post in posts:
        record = _post_record(post, feed)
        short = _short_id(post["sid"])
        listed: list[str] = []
        for att in post["att"]:
            rel = Path("attachments") / short / _safe_filename(att["fn"])
            listed.append(rel.as_posix())
            out = root / rel
            if out.is_file() and out.stat().st_size == att["fs"]:
                continue
            data = None
            if not args.offline:
                try:
                    data = _fetch_attachment(
                        feed=feed,
                        relay=relay,
                        auth_key=auth_key,
                        feed_key=feed_key,
                        post_id=post["sid"],
                        attachment=att,
                    )
                except (NomnomAuthError, NomnomRateLimited):
                    raise
                except NomnomError as e:
                    sys.stderr.write(f"warning: {att['fn']!r} of {short}: {e}\n")
            if data is None:
                missing += 1
                continue
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(data)
            files += 1
        name = f"{record['created'][:10]}-{short}.md"
        (posts_dir / name).write_text(
            _front_matter(record, listed) + "\n" + post["text"] + "\n", encoding="utf-8"
        )
    sys.stderr.write(f"exported {len(posts)} post(s) and downloaded {files} file(s) to {root}.\n")
    if missing:
        sys.stderr.write(
            f"warning: {missing} file(s) could not be downloaded. run it again to retry.\n"
        )
        return 1
    return 0
