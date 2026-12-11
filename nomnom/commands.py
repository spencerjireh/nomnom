"""Channel command handlers: feed, post, relay, init, join, channel, reset, peers."""

from __future__ import annotations

import getpass
import os
import secrets
import shutil
import sys
import time
from datetime import datetime

from .cache import (
    _cache_drop,
)
from .crypto import (
    _DEFAULT_RELAY_URL,
    _derive_channel,
    _relay_split_url,
)
from .errors import (
    NomnomError,
    NomnomNotJoined,
)
from .posting import (
    _no_channel_hint,
)
from .relay import (
    _format_join_token,
    _load_relay_config,
    _relay_clear_config,
    _relay_config_path,
    _relay_delete_member,
    _relay_get_feed_meta,
    _relay_list_members,
    _relay_mint_feed,
    _relay_put_member,
    _relay_self_test,
    _save_relay_config,
    _the_channel,
)
from .store import (
    _CHANNEL_NAME,
    Feed,
    _config_lock,
    _feed_ctx,
    _forget_peer,
    _ik_fingerprint,
    _load_feeds_config,
    _load_identity,
    _load_known_peers,
    _member_id_for,
    _persist_members_cache,
    _pin_feed_member,
    _resolve_nomnom_dir,
    _resolve_peer,
    _save_feeds_config,
    _set_device_name,
    _set_peer_nickname,
)

# ---------- relay + peers subcommand handlers ----------


def cmd_relay(args) -> int:
    action = getattr(args, "action", None)
    handlers = {
        "init": _cmd_relay_init,
        "test": _cmd_relay_test,
        "show": _cmd_relay_show,
        "clear": _cmd_relay_clear,
    }
    if action is None:
        sys.stderr.write(
            "usage: nomnom relay {init,test,show,clear}\n",
        )
        return 2
    return handlers[action](args)


def _wrangler_deploy_hint(secret: str) -> str:
    """The two-line `wrangler secret put / deploy` hint shown on the Worker side."""
    return (
        f"  echo {secret!r} | npx wrangler secret put NOMNOM_HMAC_SECRET\n  npx wrangler deploy\n"
    )


def _cmd_relay_init_interactive(*, allow_private: bool = False) -> dict | None:
    """First-device flow: prompt URL, generate secret, self-test, save, print wrangler commands."""
    sys.stderr.write(
        "relay URL (e.g. https://nomnom-relay.<account>.workers.dev): ",
    )
    sys.stderr.flush()
    try:
        url = input().strip()
    except (EOFError, KeyboardInterrupt):
        sys.stderr.write("\ninit cancelled.\n")
        return None
    if not url:
        sys.stderr.write("error: empty URL.\n")
        return None
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    url = url.rstrip("/")
    # 9 random bytes → 12 url-safe base64 chars (~72 bits). Replaces the old
    # 6-word diceware passphrase: now that the secret is generated and
    # pasted (via `relay show --token`) instead of typed, readability stops
    # mattering and entropy density wins.
    secret = secrets.token_urlsafe(9)
    candidate = {"url": url, "secret": secret}
    rc, msg = _relay_self_test(candidate)
    if rc != 0:
        sys.stderr.write(
            f"error: {msg}\n"
            "the Worker rejected the self-test. did you push this secret to it "
            "yet? see the commands below; you can re-run `nomnom relay init` "
            "after deploying.\n",
        )
        sys.stderr.write("\non the Worker side, run:\n")
        sys.stderr.write(_wrangler_deploy_hint(secret))
        return None
    try:
        _save_relay_config(url, secret, allow_private=allow_private)
    except NomnomError as e:
        sys.stderr.write(f"error: {e}\n")
        return None
    sys.stderr.write(f"saved to {_relay_config_path()} ({msg})\n")
    sys.stderr.write("\non the Worker side, run (if you haven't already):\n")
    sys.stderr.write(_wrangler_deploy_hint(secret))
    return candidate


def _cmd_relay_init(args) -> int:
    cfg = _cmd_relay_init_interactive(
        allow_private=getattr(args, "allow_private", False),
    )
    return 0 if cfg is not None else 1


def _read_password(args, *, confirm: bool) -> str:
    """Get the channel password without it touching shell history or argv.

    Order: `--password-stdin` (first line of stdin), then $NOMNOM_PASSWORD,
    then a no-echo prompt. `confirm` asks twice at the prompt: when creating a
    channel a typo would make one nobody can join."""
    if getattr(args, "password_stdin", False):
        line = sys.stdin.readline()
        return line[:-1] if line.endswith("\n") else line
    env = os.environ.get("NOMNOM_PASSWORD")
    if env:
        return env
    if not sys.stdin.isatty():
        raise NomnomError(
            "no channel password given. pass --password-stdin, set "
            "NOMNOM_PASSWORD, or run interactively.",
        )
    try:
        password = getpass.getpass("channel password: ")
        if confirm and getpass.getpass("again, to confirm: ") != password:
            raise NomnomError("the two passwords did not match.")
    except (EOFError, KeyboardInterrupt):
        sys.stderr.write("\n")
        raise NomnomError("cancelled.") from None
    return password


def _relay_for_join(relay_url: str | None, allow_private: bool) -> dict:
    """Which relay a joining device talks to: `--relay`, else the configured
    relay.json, else the built-in default. No relay secret is involved; only
    the URL (and the private-address opt-in) matter here."""
    cfg = _load_relay_config()
    if relay_url:
        url = relay_url.strip().rstrip("/")
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
    elif cfg is not None:
        url = cfg["url"]
    else:
        url = _DEFAULT_RELAY_URL
    relay: dict = {"url": url}
    if allow_private or (cfg is not None and cfg["url"] == url and cfg.get("allow_private")):
        relay["allow_private"] = True
    _relay_split_url(url)  # validate shape before anything is derived from it
    return relay


def _store_channel(
    relay: dict,
    feed_id: str,
    auth_key: bytes,
    feed_key: bytes,
    *,
    member_id: str,
    joined_at: int,
    members: list[dict],
) -> Feed:
    """Make `feed_id` this device's one channel, replacing any other."""
    feed = Feed(
        name=_CHANNEL_NAME,
        feed_id=feed_id,
        relay_url=relay["url"],
        auth_key=auth_key.hex(),
        feed_key=feed_key.hex(),
        joined_at=joined_at,
        member_id=member_id,
        members_cache=members,
        allow_private=bool(relay.get("allow_private")),
    )
    with _config_lock():
        cfg = _load_feeds_config()
        if any(f.feed_id != feed_id for f in cfg.get("feeds") or []):
            _cache_drop()  # the cached posts belong to the channel being replaced
        cfg["feeds"] = [feed]
        cfg["default"] = _CHANNEL_NAME
        _save_feeds_config(cfg)
    return feed


def _join_hint(relay_url: str) -> str:
    """How another device joins: just `nomnom join`, plus `--relay` when the
    channel is not on the built-in default relay (the relay's host is part of
    what the password is stretched with, so it has to match)."""
    if relay_url.rstrip("/") == _DEFAULT_RELAY_URL:
        return "`nomnom join`"
    return f"`nomnom join --relay {relay_url}`"


def cmd_init(args) -> int:
    """Set up the relay (first device) and create your one permanent channel.

    Run once, on the device that owns the relay. Configures relay.json if it's
    missing, asks for a channel password, and creates the channel that password
    names. Every other device then needs only the password (`nomnom join`).
    """
    if _the_channel() is not None:
        sys.stderr.write(
            "error: a channel already exists on this device. run "
            "`nomnom channel` to see it, or `nomnom reset` to start over.\n",
        )
        return 1

    relay = _load_relay_config()
    if relay is None:
        if not sys.stdin.isatty():
            sys.stderr.write(
                "error: no relay configured, and stdin is not a tty so the "
                "setup prompts can't run. run `nomnom init` interactively on "
                "the device that owns the relay.\n",
            )
            return 1
        relay = _cmd_relay_init_interactive(
            allow_private=getattr(args, "allow_private", False),
        )
        if relay is None:
            return 1

    # NomnomError propagates to the dispatcher, which prints + returns 1.
    password = _read_password(args, confirm=True)
    feed_id, auth_key, feed_key = _derive_channel(password, relay["url"])

    ident = _load_identity()
    member_id = _member_id_for(ident)
    card = {
        "member_id": member_id,
        "identity_pubkey": ident["sig_pub"],
        "name": ident["name"],
    }
    result = _relay_mint_feed(
        relay,
        feed_id=feed_id,
        auth_key=auth_key,
        member_card=card,
    )
    created_at = int(result.get("created_at") or time.time())
    _store_channel(
        relay,
        feed_id,
        auth_key,
        feed_key,
        member_id=member_id,
        joined_at=created_at,
        members=[{**card, "joined_at": created_at}],
    )
    sys.stderr.write(
        "channel created. on your other devices, run "
        f"{_join_hint(relay['url'])} and enter the same password.\n",
    )
    return 0


def _refresh_channel_roster(feed: Feed) -> list[dict]:
    """Fetch the channel roster and persist it onto `feed` and the stored copy.

    Shared by `cmd_channel` and the TUI ChannelScreen so both cache identically
    (mirrors the CLI/TUI parity goal of `_join_channel`). Raises NomnomError on
    relay failure."""
    relay, auth_key, _ = _feed_ctx(feed)
    members = _relay_list_members(relay, feed.feed_id, auth_key).get("members") or []
    for m in members:
        if isinstance(m, dict) and m.get("member_id") != feed.member_id:
            _pin_feed_member(m)
    feed.members_cache = members
    _persist_members_cache(feed)
    return members


def _forget_channel() -> None:
    """Drop the channel and its cached posts from this device."""
    with _config_lock():
        cfg = _load_feeds_config()
        cfg["feeds"] = []
        cfg["default"] = None
        _save_feeds_config(cfg)
    _cache_drop()


def _leave_channel(feed: Feed) -> None:
    """Take this device off the channel's roster, then forget the channel.

    The roster entry goes first: if the relay cannot be reached the device
    stays joined, instead of leaving a card nobody can remove from here.
    Shared by `nomnom channel leave` and the TUI."""
    relay, auth_key, _ = _feed_ctx(feed)
    _relay_delete_member(relay, feed.feed_id, auth_key, feed.member_id, strict=True)
    _forget_channel()


def _rename_device(feed: Feed | None, name: str) -> str:
    """Rename this device, here and on the channel's roster. Returns the name."""
    ident = _set_device_name(name)
    if feed is not None:
        relay, auth_key, _ = _feed_ctx(feed)
        card = {
            "member_id": feed.member_id,
            "identity_pubkey": ident["sig_pub"],
            "name": ident["name"],
        }
        _relay_put_member(relay, feed.feed_id, auth_key, feed.member_id, card)
        _refresh_channel_roster(feed)
    return ident["name"]


def _find_device(members: list[dict], ref: str) -> dict:
    """The one roster entry `ref` names: an exact name, or the start of a
    fingerprint as `nomnom channel` prints it."""
    want = ref.strip().lower()
    by_name = [m for m in members if str(m.get("name", "")).lower() == want]
    by_fp = [
        m
        for m in members
        if want.replace(":", "")
        and _ik_fingerprint(m.get("identity_pubkey", ""))
        .replace(":", "")
        .startswith(want.replace(":", ""))
    ]
    hits = by_name or by_fp
    if not hits:
        raise NomnomError(f"no device named {ref!r}. run `nomnom channel` to list them.")
    if len(hits) > 1:
        raise NomnomError(
            f"{len(hits)} devices match {ref!r}. give the start of the fingerprint instead."
        )
    return hits[0]


def _remove_device(feed: Feed, member: dict) -> None:
    relay, auth_key, _ = _feed_ctx(feed)
    _relay_delete_member(relay, feed.feed_id, auth_key, str(member["member_id"]), strict=True)


def _confirm(question: str, *, yes: bool) -> bool:
    if yes:
        return True
    if not sys.stdin.isatty():
        raise NomnomError("pass -y to confirm in a script.")
    try:
        return input(f"{question} [y/N]: ").strip().lower() in ("y", "yes")
    except EOFError:
        return False


def _print_devices(feed: Feed, members: list[dict]) -> None:
    sys.stderr.write(f"\ndevices ({len(members)}):\n")
    for m in members:
        marker = " *" if m.get("member_id") == feed.member_id else "  "
        fp = (
            _ik_fingerprint(m.get("identity_pubkey", ""))
            if m.get("identity_pubkey")
            else "(no key)"
        )
        sys.stderr.write(f"{marker} {m.get('name', '?'):<28} {fp}\n")


def cmd_channel(args) -> int:
    """Show the channel and its devices, or rename / remove / leave.

    There is no secret to print: the channel is its password, which is not
    stored. To add a device, run `nomnom join` there and type the password."""
    action = getattr(args, "action", None)
    value = getattr(args, "value", None)
    yes = bool(getattr(args, "yes", False))
    feed = _the_channel()
    if action == "rename":
        if not value:
            raise NomnomError("usage: nomnom channel rename NAME")
        name = _rename_device(feed, value)
        sys.stderr.write(f"this device is now {name!r}.\n")
        return 0
    if feed is None:
        raise NomnomNotJoined(_no_channel_hint())
    if action == "leave":
        if not _confirm(
            "take this device off the channel? its posts stay; rejoin with the password.",
            yes=yes,
        ):
            sys.stderr.write("still joined.\n")
            return 1
        _leave_channel(feed)
        sys.stderr.write("left the channel.\n")
        return 0
    if action == "remove":
        if not value:
            raise NomnomError("usage: nomnom channel remove DEVICE")
        member = _find_device(_refresh_channel_roster(feed), value)
        if member.get("member_id") == feed.member_id:
            raise NomnomError("that is this device. use `nomnom channel leave`.")
        if not _confirm(
            f"remove {member.get('name', '?')!r} from the device list? "
            "it can rejoin while it knows the password.",
            yes=yes,
        ):
            sys.stderr.write("kept.\n")
            return 1
        _remove_device(feed, member)
        sys.stderr.write(f"removed {member.get('name', '?')!r}.\n")
        return 0
    print(f"relay: {feed.relay_url}")
    sys.stderr.write(
        f"to add a device, run {_join_hint(feed.relay_url)} on it and enter "
        "your channel password.\n",
    )
    try:
        members = _refresh_channel_roster(feed)
    except NomnomError as e:
        sys.stderr.write(f"\nwarning: could not fetch devices: {e}\n")
        return 0
    _print_devices(feed, members)
    return 0


def _join_channel(
    password: str,
    relay_url: str | None = None,
    *,
    allow_private: bool = False,
) -> Feed:
    """Add this device to the channel `password` names on the relay.

    Performs the relay handshake, replaces any channel already stored on this
    device, persists feeds.json, and returns the stored Feed. Raises
    NomnomError on a bad password or a relay failure (a wrong password and a
    channel that does not exist are the same answer from the relay). Shared by
    `cmd_join` (CLI) and the TUI ChannelScreen so both behave identically.
    """
    relay = _relay_for_join(relay_url, allow_private)
    feed_id, auth_key, feed_key = _derive_channel(password, relay["url"])
    # Probe before publishing a member card: a wrong password stops here.
    _relay_get_feed_meta(relay, feed_id, auth_key)
    ident = _load_identity()
    member_id = _member_id_for(ident)
    card = {
        "member_id": member_id,
        "identity_pubkey": ident["sig_pub"],
        "name": ident["name"],
    }
    _relay_put_member(relay, feed_id, auth_key, member_id, card)
    roster = list(_relay_list_members(relay, feed_id, auth_key).get("members") or [])
    for m in roster:
        if isinstance(m, dict) and m.get("member_id") != member_id:
            _pin_feed_member(m)
    return _store_channel(
        relay,
        feed_id,
        auth_key,
        feed_key,
        member_id=member_id,
        joined_at=int(time.time()),
        members=roster,
    )


def cmd_join(args) -> int:
    """Add this device to your channel with its password.

    Needs nothing but the password: no relay secret, nothing to paste.
    Replaces any channel already configured on this device, so re-pairing is
    just running this again.
    """
    # NomnomError propagates to the dispatcher, which prints + returns 1.
    password = _read_password(args, confirm=False)
    feed = _join_channel(
        password,
        getattr(args, "relay", None),
        allow_private=getattr(args, "allow_private", False),
    )
    sys.stderr.write(
        f"joined the channel ({len(feed.members_cache)} device(s)).\n",
    )
    return 0


def _cmd_relay_test(_args) -> int:
    cfg = _load_relay_config()
    if cfg is None:
        sys.stderr.write("error: no relay configured.\n")
        return 1
    rc, msg = _relay_self_test(cfg)
    sys.stderr.write(msg + "\n")
    return rc


def _cmd_relay_show(args) -> int:
    cfg = _load_relay_config()
    if cfg is None:
        sys.stderr.write("no relay configured.\n")
        return 1
    if getattr(args, "token", False):
        # Reduce the stored https://host URL back to the bare host the token
        # format expects. `_load_relay_config` already rejects http(s)-less
        # URLs and strips trailing slashes.
        host = cfg["url"].split("://", 1)[1]
        print(_format_join_token(host, cfg["secret"]))
        return 0
    redacted = cfg["secret"]
    redacted = "*" * max(0, len(redacted) - 4) + redacted[-4:] if redacted else ""
    print(f"url:    {cfg['url']}")
    print(f"secret: {redacted}")
    return 0


def _cmd_relay_clear(_args) -> int:
    cfg = _load_relay_config()
    if cfg is None:
        sys.stderr.write("no relay configured.\n")
        return 0
    try:
        ans = input(f"delete {_relay_config_path()}? [y/N]: ").strip().lower()
    except EOFError:
        ans = ""
    if ans not in ("y", "yes"):
        sys.stderr.write("aborted.\n")
        return 1
    _relay_clear_config()
    sys.stderr.write("cleared.\n")
    return 0


def cmd_reset(_args) -> int:
    """Wipe ~/.config/nomnom/ after y/N confirmation.

    Refuses on a non-tty stdin so a piped invocation can't accidentally
    blow away the user's pins and identity. Identity rotation invalidates
    every remote pin, so this is intentionally a one-shot foot-gun.
    """
    target = _resolve_nomnom_dir()
    if not target.exists():
        sys.stderr.write(f"nothing to reset ({target} does not exist).\n")
        return 0
    if not sys.stdin.isatty():
        sys.stderr.write(
            "error: `nomnom reset` requires a tty (refuses non-interactive "
            "stdin to avoid accidental wipe).\n",
        )
        return 2
    try:
        entries = sorted(p.name for p in target.iterdir())
    except OSError as e:
        sys.stderr.write(f"error: cannot read {target}: {e}\n")
        return 1
    if not entries:
        sys.stderr.write(f"nothing to reset ({target} is empty).\n")
        return 0
    sys.stderr.write(
        f"about to delete {target} and {len(entries)} entries "
        f"({', '.join(entries)}).\n"
        f"this wipes identity, pinned identities, the channel, its cached "
        f"posts, and relay config, and takes this device off the channel's list. "
        f"the channel and its posts are untouched: rejoin with `nomnom join` and "
        f"the password.\n",
    )
    try:
        ans = input("proceed? [y/N]: ").strip().lower()
    except EOFError:
        ans = ""
    if ans not in ("y", "yes"):
        sys.stderr.write("aborted.\n")
        return 1
    feed = _the_channel()
    if feed is not None:
        try:
            _leave_channel(feed)
        except NomnomError as e:
            sys.stderr.write(
                f"warning: could not take this device off the channel's list ({e}). "
                "remove it from another device with `nomnom channel remove`.\n"
            )
    try:
        shutil.rmtree(target)
    except OSError as e:
        sys.stderr.write(f"error: rmtree failed: {e}\n")
        return 1
    sys.stderr.write(f"cleared {target}.\n")
    return 0


def cmd_peers(args) -> int:
    action = getattr(args, "action", None)
    handlers = {
        "list": _cmd_peers_list,
        "nickname": _cmd_peers_nickname,
        "forget": _cmd_peers_forget,
        "fingerprint": _cmd_peers_fingerprint,
    }
    if action is None:
        return _cmd_peers_list(args)
    return handlers[action](args)


def _cmd_peers_list(_args) -> int:
    peers = _load_known_peers()
    if not peers:
        sys.stderr.write("no pinned peers.\n")
        return 0
    rows = []
    for pid, rec in peers.items():
        if not isinstance(rec, dict):
            continue
        name = rec.get("name") or "?"
        nickname = rec.get("nickname") or ""
        fp = _ik_fingerprint(rec.get("sig_pub") or rec.get("ik_pub", ""))
        last = rec.get("last_transfer")
        last_str = (
            datetime.fromtimestamp(int(last)).strftime("%Y-%m-%d %H:%M")
            if isinstance(last, (int, float)) and last
            else "never"
        )
        count = rec.get("transfer_count") or 0
        rows.append((nickname or name, name, pid, fp, last_str, count))
    if not rows:
        sys.stderr.write("no pinned peers.\n")
        return 0
    width = max(len(r[0]) for r in rows)
    for nick, name, pid, fp, last, count in rows:
        primary = nick.ljust(width)
        name_str = f"({name})" if nick and nick != name else ""
        print(f"{primary}  {fp}  {pid[:12]}.. xfers={count} last={last} {name_str}")
    return 0


def _cmd_peers_nickname(args) -> int:
    result = _set_peer_nickname(args.peer, args.name or None)
    if result is None:
        sys.stderr.write(f"error: no peer matches {args.peer!r}.\n")
        return 1
    pid, nick = result
    if nick:
        sys.stderr.write(f"set nickname of {pid[:12]}.. -> {nick!r}.\n")
    else:
        sys.stderr.write(f"cleared nickname of {pid[:12]}..\n")
    return 0


def _cmd_peers_forget(args) -> int:
    dropped = _forget_peer(args.peer)
    if not dropped:
        sys.stderr.write(f"error: no peer matches {args.peer!r}.\n")
        return 1
    sys.stderr.write(f"dropped pin for {', '.join(dropped)}.\n")
    return 0


def _cmd_peers_fingerprint(args) -> int:
    matches = _resolve_peer(args.peer)
    if not matches:
        sys.stderr.write(f"error: no peer matches {args.peer!r}.\n")
        return 1
    if len(matches) > 1:
        sys.stderr.write(f"error: peer {args.peer!r} is ambiguous.\n")
        return 1
    _pid, rec = matches[0]
    print(_ik_fingerprint(rec.get("sig_pub") or rec.get("ik_pub", "")))
    return 0
